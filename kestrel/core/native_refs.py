"""Bounded x86/x64 address references, never native source recovery or execution."""
from dataclasses import dataclass
from bisect import bisect_right
import re


@dataclass
class NativeGraph:
    graph: dict


def inspect_native(path):
    import pefile
    from pathlib import Path
    from .blob_evidence import facts
    from .assets import asset_entry
    from .models import Kind
    if Path(path).stat().st_size > 64 << 20:
        raise ValueError('Native evidence input exceeds the 64 MiB limit')
    pe = pefile.PE(str(path), fast_load=True)
    try:
        pe.parse_data_directories(directories=[1, 2, 6, 13])
        base = pe.OPTIONAL_HEADER.ImageBase
        sections = [(base+s.VirtualAddress, s.PointerToRawData, s.get_data(), bool(s.Characteristics & 0x20000000))
                    for s in pe.sections if s.SizeOfRawData <= 32 << 20]
        imports = {}
        for library in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
            for item in library.imports[:8192]:
                imports[item.address] = library.dll.decode('ascii', 'replace') + '!' + (item.name.decode('ascii', 'replace') if item.name else '#' + str(item.ordinal))
        strings = {}
        for va, offset, data, executable in sections:
            for match in re.finditer(rb'[\x20-\x7e]{4,}', data):
                if len(strings) >= 12000:
                    break
                strings[va+match.start()] = {'text': match.group()[:240].decode('ascii'),
                    'va': hex(va+match.start()), 'file_offset': offset+match.start(), 'encoding': 'ASCII', 'references': []}
            for match in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}', data):
                if len(strings) >= 16000:
                    break
                strings[va+match.start()] = {'text': match.group()[:480].decode('utf-16le'),
                    'va': hex(va+match.start()), 'file_offset': offset+match.start(), 'encoding': 'UTF-16LE', 'references': []}
        report = {'confidence': 'guessed', 'address_basis': 'preferred image virtual addresses; file offsets recorded separately',
            'imports': [{'name': name, 'iat_va': hex(va), 'confidence': 'verified', 'references': []} for va,name in imports.items()],
            'strings': list(strings.values()), 'functions': [], 'calls': [],
            'limits': 'x86/x64 linear instruction decoding, at most 400000 instructions and 8 MiB code. '
                      'Embedded data may decode as instructions. Function extents inferred from entry point/direct call targets are guessed. '
                      'Only literal address references and direct calls/IAT operands are resolved. Register and virtual calls remain unresolved. '
                      'A call graph is not buffer dataflow, and does not establish what happens to ReadFile output.'}
        file_data = Path(path).read_bytes()
        version_info = {}
        for group in getattr(pe, 'FileInfo', []):
            for item in group:
                for table in getattr(item, 'StringTable', []):
                    version_info.update({key.decode('utf-8','replace'):value.decode('utf-8','replace') for key,value in table.entries.items()})
        signature = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4] if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY)>4 else None
        detections = []
        lua_version = re.search(rb'\$LuaVersion:\s*Lua\s+([0-9.]+)',file_data)
        if lua_version:
            detections.append({'name': 'Embedded Lua '+lua_version[1].decode(), 'confidence':'verified',
                               'evidence': 'Literal Lua version marker at file offset '+hex(lua_version.start())})
        if b'.cpp' in file_data or b'.?AV' in file_data:
            detections.append({'name':'C++ compiler/runtime clues', 'confidence':'guessed',
                'evidence':'C++ source-path suffix and/or MSVC-style RTTI text; source language is not encoded conclusively in a PE header'})
        if b'Microsoft Visual C++ Runtime Library' in file_data:
            detections.append({'name':'Microsoft Visual C++ runtime', 'confidence':'guessed',
                               'evidence':'Runtime name string embedded in file; this does not prove an exact compiler version'})
        for section in pe.sections:
            if section.Name.rstrip(b'\0').upper().startswith(b'UPX'):
                detections.append({'name':'UPX-like section name', 'confidence':'guessed',
                                   'evidence':repr(section.Name)+'; section names can be spoofed'})
        overview = {'confidence':'verified', 'format':'PE32+' if pe.OPTIONAL_HEADER.Magic==0x20b else 'PE32',
            'architecture':{0x14c:'x86',0x8664:'x64',0xaa64:'ARM64'}.get(pe.FILE_HEADER.Machine,hex(pe.FILE_HEADER.Machine)),
            'machine_code':hex(pe.FILE_HEADER.Machine), 'image_base':hex(base),
            'entry_point_rva':hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            'entry_point_va':hex(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            'subsystem':pefile.SUBSYSTEM_TYPE.get(pe.OPTIONAL_HEADER.Subsystem,str(pe.OPTIONAL_HEADER.Subsystem)),
            'linker_version_field':f'{pe.OPTIONAL_HEADER.MajorLinkerVersion}.{pe.OPTIONAL_HEADER.MinorLinkerVersion}',
            'timestamp_raw':pe.FILE_HEADER.TimeDateStamp, 'timestamp_note':'Header value may be forged or reproducible; not proof of build time',
            'certificate_table':'present; signature and trust NOT validated' if signature and signature.VirtualAddress else 'absent',
            'overlay_start_file_offset':pe.get_overlay_data_start_offset(),
            'version_resources':version_info,'file_measurements':facts(file_data),
            'sections':[{'name':s.Name.rstrip(b'\0').decode('ascii','replace'), 'rva':hex(s.VirtualAddress),
                         'file_offset':s.PointerToRawData,'raw_size':s.SizeOfRawData,'virtual_size':s.Misc_VirtualSize,
                         'characteristics':hex(s.Characteristics),'entropy':round(s.get_entropy(),6)} for s in pe.sections],
            'detections':detections,'packer_status':'unresolved; no full packer signature database or unpacking performed',
            'key_status':'unresolved; no key search performed', 'executed':False}
        from .detection import detect, protector_clues
        overview['protector_and_packer_clues'] = protector_clues(file_data,[s.Name.rstrip(b'\0').decode('ascii','replace') for s in pe.sections])
        overview['detect_it_easy'] = detect(path)
        overview['protector_status'] = 'unresolved; inspect detector matches and their evidence. No match does not prove absence of protection.'
        detected = overview['detect_it_easy']
        if detected.get('status') == 'signature results':
            matches = [value for scan in detected.get('result',{}).get('detects',[]) for value in scan.get('values',[])]
            for category,field in (('compiler','compiler'),('linker','linker'),('tool','toolchain')):
                names=[item.get('string',item.get('name','')) for item in matches if item.get('type','').lower()==category]
                overview[field] = {'result':'; '.join(names) or 'unresolved; no signature reported',
                                   'confidence':'guessed' if names else 'unresolved','evidence':'Detect It Easy signature output'}
            overview['protector_signature_matches'] = [item for item in matches if item.get('type','').lower() in ('protector','protection','cryptor')]
            overview['packer_signature_matches'] = [item for item in matches if item.get('type','').lower() == 'packer']
            overview['protector_status'] = 'Signature match(es) reported; inspect evidence' if overview['protector_signature_matches'] else 'No protector signature reported by Detect It Easy; protection remains unresolved'
            overview['packer_status'] = 'Signature match(es) reported; inspect evidence' if overview['packer_signature_matches'] else 'No packer signature reported by Detect It Easy; packing remains unresolved'
        report['file_overview'] = overview
        graph = {'blocks': [], 'edges': []}
        if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY)>14 and pe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress:
            report['status'] = 'unresolved: managed CLR image; use CIL / managed decompilation instead of native linear decoding'
            return report, NativeGraph(graph)
        try:
            from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
        except ImportError:
            report['status'] = 'unresolved: install capstone for native instruction references'
            return report, NativeGraph(graph)
        if pe.FILE_HEADER.Machine not in (0x14c, 0x8664):
            report['status'] = 'unresolved: native reference reader supports x86 and x64 only'
            return report, NativeGraph(graph)
        decoder = Cs(CS_ARCH_X86, CS_MODE_32 if pe.FILE_HEADER.Machine == 0x14c else CS_MODE_64)
        decoder.skipdata = True
        def in_code(address):
            return any(va <= address < va+len(data) for va,_,data,executable in sections if executable)
        calls, refs, seeds, thunks = [], [], {base+pe.OPTIONAL_HEADER.AddressOfEntryPoint}, {}
        count = code_bytes = 0
        for va, offset, data, executable in sections:
            if not executable or code_bytes >= 8 << 20 or count >= 400000:
                continue
            data = data[:(8 << 20)-code_bytes]
            code_bytes += len(data)
            for address, size, mnemonic, operands in decoder.disasm_lite(data, va):
                count += 1
                if count > 400000:
                    break
                # Resolve only literal absolute or RIP-relative memory addresses.
                memory = re.fullmatch(r'(?:\w+ ptr )?\[(0x[0-9a-f]+)\]', operands)
                rip = re.search(r'\[rip\s*([+-])\s*(0x[0-9a-f]+)\]', operands)
                memory_address = int(memory[1],16) if memory else address+size+(int(rip[2],16) * (1 if rip[1]=='+' else -1)) if rip else None
                if mnemonic in ('call', 'jmp'):
                    direct = re.fullmatch(r'0x[0-9a-f]+', operands)
                    target = int(operands,16) if direct else memory_address if memory_address in imports else None
                    if mnemonic == 'jmp' and target in imports:
                        thunks[address] = target
                    if mnemonic == 'call':
                        calls.append({'site': address, 'file_offset': offset+address-va, 'target': target,
                                      'instruction': mnemonic+' '+operands})
                        if direct and in_code(target):
                            seeds.add(target)
                addresses = {int(value,16) for value in re.findall(r'0x[0-9a-f]+', operands)} if not rip else {memory_address}
                for target in addresses:
                    if target in strings and len(refs) < 40000:
                        refs.append((address, offset+address-va, target, mnemonic+' '+operands))
        seed_list = sorted(seed for seed in seeds if in_code(seed))
        def owner(site):
            i = bisect_right(seed_list, site)-1
            return seed_list[i] if i >= 0 and in_code(site) else None
        functions = {seed: {'name': f'sub_{seed:x}', 'va': hex(seed), 'confidence': 'guessed',
            'evidence': 'PE entry point or direct CALL target; extent inferred, not established'} for seed in seed_list}
        import_records = {int(item['iat_va'],16): item for item in report['imports']}
        for call in calls[:40000]:
            source = owner(call['site'])
            target = thunks.get(call['target'], call['target'])
            record = {'site_va': hex(call['site']), 'file_offset': call['file_offset'], 'instruction': call['instruction'],
                'caller_candidate': hex(source) if source is not None else 'unresolved', 'caller_confidence': 'guessed',
                'target': imports.get(target, hex(target) if target is not None else 'unresolved'),
                'target_confidence': 'verified' if target in imports or target in functions else 'unresolved',
                'runtime_execution': 'unresolved; static address resolution only'}
            report['calls'].append(record)
            if target in import_records:
                import_records[target]['references'].append(record)
            call['source'], call['resolved_target'] = source, target
        for address, offset, target, instruction in refs:
            source = owner(address)
            if len(strings[target]['references']) < 100:
                strings[target]['references'].append({'instruction_va': hex(address), 'file_offset': offset,
                    'function_candidate': hex(source) if source is not None else 'unresolved',
                    'instruction': instruction, 'confidence': 'guessed', 'evidence': 'literal operand matches string address; no runtime access observed'})
        report['functions'] = list(functions.values())[:8000]
        report['decoded_instructions'] = min(count, 400000)
        report['status'] = 'guessed: native instruction references available; source and buffer dataflow unresolved'
        io_pattern = re.compile(r'ReadFile|CreateFile|fread|fopen|Crypt|BCrypt|lua_|luaL_', re.I)
        focused = [c for c in calls[:40000] if io_pattern.search(imports.get(c.get('resolved_target'),''))]
        selected = {c['source'] for c in focused if c.get('source') is not None}
        selected = set(sorted(selected)[:24])
        # One caller layer, then outgoing call targets; keep the visual bounded.
        parents = {c.get('source') for c in calls[:40000] if c.get('resolved_target') in selected and c.get('source') is not None}
        selected.update(sorted(parents)[:12])
        for call in focused + calls[:40000]:
            if call.get('source') in selected and call.get('resolved_target') is not None and len(selected) < 70:
                selected.add(call['resolved_target'])
        for node in sorted(selected):
            label = imports.get(node, f'sub_{node:x} | guessed')
            explanation = ['Import target verified from PE import table; runtime call not observed.'] if node in imports else ['Function candidate inferred from static call targets; boundaries and behavior remain guessed.']
            if node not in imports:
                explanation.extend(f'Calls {c["target"]} at {c["site_va"]}.' for c in report['calls'] if c['caller_candidate']==hex(node))
            graph['blocks'].append({'id': node, 'label': label, 'explanation': explanation,
                'instructions': [{'offset': node, 'opname': 'CALL', 'argument': label}]})
        edges = set()
        for call in calls[:40000]:
            source, target = call.get('source'), call.get('resolved_target')
            if source in selected and target in selected and (source,target) not in edges:
                edges.add((source,target))
                graph['edges'].append({'source': source, 'target': target, 'kind': 'call',
                    'explanation': f'{call["instruction"]} at VA 0x{call["site"]:x}, file offset 0x{call["file_offset"]:x}. '
                    'Caller function boundary is guessed. Static call relation only; buffer flow and runtime behavior unresolved.'})
        report['call_graph_status'] = 'guessed: limited neighborhood around imported file I/O, crypto and Lua calls' if graph['blocks'] else 'unresolved: no matching imported call sites in decoded code'
        report['key_status'] = 'unresolved; no key search performed'
        return report, NativeGraph(graph)
    finally:
        pe.close()


def entries(path):
    from .assets import asset_entry
    from .blob_evidence import report_text
    import pefile
    try:
        report, graph = inspect_native(path)
    except (ValueError, OSError, pefile.PEFormatError) as exc:
        return [], [f'Native references unavailable: {exc}']
    result = []
    # Separate reports keep ordinary source/text views bounded and easy to find.
    parts = [('File detection overview.json',report.get('file_overview',{}),'verified'),
        ('Native imports and references.json',{'imports':report['imports'],'limits':report['limits']},'guessed'),
        ('Native strings and references.json',{'strings':report['strings'],'limits':report['limits']},'guessed'),
        ('Native functions and calls.json',{key:value for key,value in report.items() if key not in ('imports','strings','file_overview')},'guessed')]
    for name, value, confidence in parts:
        text = report_text(value)
        entry = asset_entry(name,text.encode(),'native-analysis',str(path))
        entry.content_type, entry.source = 'text', text
        if name == 'File detection overview.json':
            entry.content_type = 'detection'
        entry.confidence = confidence
        entry.provenance = {'source_file':str(path),'offset_basis':'derived static report; original offsets inside records'}
        result.append(entry)
    if graph.graph['blocks']:
        node = asset_entry('Native call graph', b'', 'native-analysis', str(path))
        node.content_type = 'native-graph'
        node.code = graph
        node.confidence = 'guessed'
        result.append(node)
    return result, []
