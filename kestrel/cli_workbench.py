"""Headless access to workbench actions, sharing the GUI's parsers and editors."""
from dataclasses import asdict, replace
import base64
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tokenize

COMMANDS = {'unpack','analysis-graph','rename-source','risk-scan','deobfuscate','extract-project','extract-bytecode','strip-code','native-session','patch-native','credits','decompile-native','decompile-jvm','decompile-apk','apk-info','rename-native','capabilities','instructions','views','view','export','export-all','image-preview','audio-play',
    'base64','metadata','values','edit-values','build','project','scratchpad','functions','search','xref',
    'sandbox','backends','mcp','gui'}

ACTION_MAP = {
    'static malware risk indicators':'risk-scan',
    'open / file info / protector detection':'inspect, detect', 'hex / blob histogram / provenance':'hex, evidence',
    'source / bytecode / strings / reports / engine selection':'views, view, decompile, decompile-managed',
    'functions / references / find':'functions, search, xref', 'flow / plain English / native call graph / SVG':'graph, view --mode graph',
    'export resource / image / audio / all members':'export, export-all, image-preview, audio-play',
    'Base64 decoder':'base64', 'image / EXE / DLL metadata editing / clean copy':'metadata show, metadata edit, metadata clean',
    'change source values / build EXE':'values, edit-values, build, check-source',
    'analysis projects / aliases / comments / bookmarks / tabs / source buffers':'project create, project read, project update',
    'byte scratchpad':'scratchpad', 'guest session / behavior report':'sandbox prepare, sandbox run, sandbox report',
    'native / JVM recovery / analysis-only identifier rename':'decompile-native, decompile-jvm, rename-native',
    'C constant edit to new EXE/DLL':'patch-native --report REPORT --function ADDRESS --source EDITED.c [--output NEW]',
    'credits / upstream licenses':'credits', 'backend setup / status':'backends, doctor', 'AI instructions / MCP':'instructions, mcp',
    'open desktop app':'gui', 'window geometry / zoom / selection':'presentation state; use graph SVG, project tabs and explicit module/scope selectors',
}


def configure(commands):
    p=commands.add_parser('analysis-graph');p.add_argument('path')
    p=commands.add_parser('rename-source');p.add_argument('path');p.add_argument('--old',required=True);p.add_argument('--new',required=True)
    p=commands.add_parser('risk-scan',help='Static behavioral indicators with evidence; never runs the target')
    p.add_argument('path');p.add_argument('--max-mib',type=int,default=64);p.add_argument('--max-findings',type=int,default=150);p.add_argument('--include-dependencies',action='store_true')
    p=commands.add_parser('deobfuscate',help='Static obfuscator markers and bounded literal codec decoding')
    p.add_argument('path');p.add_argument('--module');p.add_argument('--container');p.add_argument('--runtime');p.add_argument('--rkey');p.add_argument('--output')
    for name in ('extract-project','extract-bytecode'):
        p=commands.add_parser(name,help='Extract recovered source for an IDE' if name=='extract-project' else 'Extract original PYC / PYZ / Lua / LUAC')
        p.add_argument('path');p.add_argument('--directory',required=True)
        p.add_argument('--include-dependencies',action='store_true')
        p.add_argument('--engine',choices=['native','auto','pycdc'],default='native')
    p=commands.add_parser('strip-code',help='Preview unreachable module-level Python functions; never edits an EXE')
    p.add_argument('path');p.add_argument('--output');p.add_argument('--closed-world',action='store_true')
    p = commands.add_parser('native-session', help='Persistent native analysis, batch edits, xrefs, SSA traces and call reachability')
    p.add_argument('action', choices=['create','show','batch','undo','redo','xrefs','trace','calls','callgraph','search'])
    p.add_argument('path'); p.add_argument('--report'); p.add_argument('--function'); p.add_argument('--symbol'); p.add_argument('--query')
    p.add_argument('--edits', help='JSON array: rename/type/comment/field records with an address')
    p.add_argument('--depth', type=int, default=2); p.add_argument('--output')

    p = commands.add_parser('patch-native')
    p.add_argument('path'); p.add_argument('--report', required=True); p.add_argument('--function', required=True)
    p.add_argument('--source', required=True, help='Edited C pseudocode file; one changed integer')
    p.add_argument('--project', help='Optional analysis names/type projections used in edited source')
    p.add_argument('--output', help='New binary; omit to preview the byte patch only')

    u=commands.add_parser('unpack');u.add_argument('path');u.add_argument('--directory',required=True)
    commands.add_parser('apk-info').add_argument('path')
    p=commands.add_parser('decompile-apk')
    p.add_argument('path')
    p.add_argument('--directory', required=True)
    for name in ('decompile-native', 'decompile-jvm'):
        p = commands.add_parser(name)
        p.add_argument('path'); p.add_argument('--output')
        if name == 'decompile-native':
            p.add_argument('--function'); p.add_argument('--max-functions', type=int, default=200)
            p.add_argument('--timeout', type=int, default=180)
            p.add_argument('--project')
            p.add_argument('--processor', help='Ghidra language ID: force raw binary import')
            p.add_argument('--base-address', help='Hexadecimal raw load/entry address; default 0')
    p = commands.add_parser('rename-native')
    p.add_argument('path', help='Saved analysis project')
    p.add_argument('--function', required=True); p.add_argument('--old', required=True)
    p.add_argument('--new', required=True); p.add_argument('--output', required=True)

    for name in ('capabilities','instructions','credits'):
        commands.add_parser(name)
    for name in ('views','view','export','export-all','image-preview','audio-play','functions','search','xref'):
        p=commands.add_parser(name)
        p.add_argument('path')
        p.add_argument('--report', help='Saved native/JVM analysis JSON bound to the input hash')
        if name not in ('views','export-all'):
            p.add_argument('--module');p.add_argument('--container')
        if name in ('export','image-preview'):
            p.add_argument('--output',required=True)
        if name=='export-all':p.add_argument('--directory',required=True)
        if name=='view':
            p.add_argument('--text-page',type=int,help='Zero-based 256 KiB UTF-8 preview page')
            p.add_argument('--mode',default='source',choices=['source','approx','bytecode','lua','lua-bytecode','text','strings','hex','metadata','blob','detection','graph','image','audio','csharp','cil','pseudocode','java','javascript'])
            p.add_argument('--engine',default='native',choices=['auto','native','pycdc']);p.add_argument('--output');p.add_argument('--scope',default='<module>')
        if name=='image-preview':p.add_argument('--crop',nargs=4,type=int,metavar=('LEFT','TOP','RIGHT','BOTTOM'))
        if name=='audio-play':p.add_argument('--seconds',type=int,default=30)
        if name in ('search','xref'):p.add_argument('query');p.add_argument('--decompiled',action='store_true',help='Also search recovered Python text; may be slow across many modules')
    p=commands.add_parser('base64');p.add_argument('text',nargs='?');p.add_argument('--input');p.add_argument('--output');p.add_argument('--strict-padding',action='store_true')
    p=commands.add_parser('metadata');p.add_argument('action',choices=['show','edit','clean']);p.add_argument('path');p.add_argument('--module');p.add_argument('--container');p.add_argument('--fields');p.add_argument('--output')
    for name in ('values','edit-values'):
        p=commands.add_parser(name);p.add_argument('path')
        if name=='edit-values':p.add_argument('--changes',required=True);p.add_argument('--output',required=True)
    p=commands.add_parser('build');p.add_argument('path');p.add_argument('--output',required=True);p.add_argument('--python');p.add_argument('--module-source',action='append',default=[]);p.add_argument('--windowed',action='store_true')
    p=commands.add_parser('project');p.add_argument('action',choices=['create','read','update']);p.add_argument('path');p.add_argument('--input');p.add_argument('--state');p.add_argument('--output')
    p=commands.add_parser('scratchpad');p.add_argument('hex');p.add_argument('--output')
    p=commands.add_parser('sandbox');p.add_argument('action',choices=['prepare','run','report','status']);p.add_argument('path',nargs='?');p.add_argument('--directory');p.add_argument('--duration',type=int,default=30)
    p=commands.add_parser('backends');p.add_argument('action',choices=['status','install']);p.add_argument('--backend',choices=['die','unluac','ghidra','cfr','jadx']);p.add_argument('--directory')
    p=commands.add_parser('mcp');p.add_argument('--root',required=True)
    p=commands.add_parser('gui');p.add_argument('path',nargs='?')


def read_json(path,limit=16 << 20):
    with Path(path).open('rb') as f:data=f.read(limit+1)
    if len(data)>limit:raise ValueError('JSON input exceeds its read limit')
    return json.loads(data.decode('utf-8-sig'))


def write_new(path,data):
    target=Path(path).resolve()
    with target.open('xb') as f:f.write(data)
    return str(target)


def load(path):
    from .core.analysis import analyze
    result=analyze(str(path))
    if result.error:raise ValueError(result.error)
    return result


def member(result,name=None,container=None):
    matches=[e for e in result.entries if (not name or e.name==name) and (not container or e.container==container)]
    if not name and len(matches)>1:
        roots=[e for e in matches if e.kind.value=='entrypoint']
        if len(roots)==1:return roots[0]
    if len(matches)!=1:raise ValueError('Select one entry with --module NAME and optional --container; use inspect to list names')
    return matches[0]


def input_bytes(args):
    if getattr(args,'module',None):
        return member(load(args.path),args.module,args.container).payload
    with Path(args.path).open('rb') as f:data=f.read((64 << 20)+1)
    if len(data)>64 << 20:raise ValueError('Input exceeds 64 MiB')
    return data


def qt_app():
    os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
    from PySide6.QtWidgets import QApplication
    from .app import configure_application
    app=QApplication.instance()
    if app is None:
        app=QApplication([]);configure_application(app)
    return app


def graph_svg(entry,path,scope='<module>'):
    from .cli import compatible_code
    from .ui.flow_view import FlowView
    from PySide6.QtCore import QCoreApplication,QEvent
    target=Path(path)
    if target.exists():raise FileExistsError('SVG output already exists')
    app=qt_app();view=FlowView()
    try:
        view.set_entry(replace(entry,code=compatible_code(entry)))
        index=view.selector.findText(scope)
        if index<0 and scope!='<module>':raise ValueError('Unknown graph scope')
        if index>=0:view.selector.setCurrentIndex(index)
        if not view.scene.items():raise ValueError(view.note.text())
        view.save_svg(str(target))
    finally:
        view.deleteLater();QCoreApplication.sendPostedEvents(None,QEvent.DeferredDelete)
    return str(target.resolve())


def run(args):
    c=args.command
    if c=='unpack':
        from .core.unpack import unpack
        return unpack(args.path,args.directory)
    if c == 'apk-info':
        from .core.android import inspect_android
        kind, entries, warnings, properties = inspect_android(args.path)
        return {'format':kind, 'warnings':warnings, 'properties':properties,
                'manifest':next((json.loads(e.payload) for e in entries if e.container=='apk-report'),None)}
    if c == 'decompile-apk':
        from .core.android import decompile_android
        return decompile_android(args.path, args.directory)
    if c == 'analysis-graph':
        from .core.analysis_index import call_graph
        result=load(args.path)
        from .cli import compatible_code
        skipped=[]
        for entry in result.entries:
            if getattr(entry.kind,'value',entry.kind) in ('entrypoint','user') and entry.code is None:
                try:entry.code=compatible_code(entry)
                except (ValueError,TypeError,EOFError,SyntaxError) as exc:skipped.append({'module':entry.name,'reason':str(exc)})
        return {**call_graph(result),'skipped_modules':skipped}
    if c == 'rename-source':
        from .core.refinements import rename_source
        with tokenize.open(args.path) as stream:return rename_source(stream.read(),args.old,args.new)
    if c == 'risk-scan':
        from .core.risk_scan import scan
        return scan(load(args.path),max_bytes=args.max_mib*1024*1024,max_findings=args.max_findings,include_dependencies=args.include_dependencies)
    if c == 'deobfuscate':
        from .core.obfuscation import inspect_obfuscation
        from .core.normalize.pyarmor import normalize_file
        if args.module or Path(args.path).suffix.lower() in ('.exe','.pyz','.zip','.pyzw'):
            result=load(args.path)
            selected=[member(result,args.module,args.container)] if args.module else result.entries
            protected=[entry for entry in selected if entry.evidence.get('pyarmor')]
            if protected:
                reports=[]
                for entry in protected:
                    report=dict(entry.evidence['pyarmor'])
                    report['module']=entry.name;report['container']=entry.container
                    if args.output:
                        if len(protected)!=1:raise ValueError('Select one archive module for normalized PYC export')
                        if report['partial']:report['output_skipped']='Protected payload remains incomplete'
                        else:report['output']=write_new(args.output,entry.pyc_magic+bytes(12)+entry.payload)
                    reports.append(report)
                return {'plugins':[{'plugin':'pyarmor','status':'detected from archive wrapper and runtime'}],'pyarmor':reports,'input_executed':False,'scope':'extracted archive modules'}
            if args.module:
                return inspect_obfuscation(selected[0].payload)
            return {'plugins':[],'pyarmor':[],'input_executed':False,'note':'No PyArmor wrapper found in extracted Python modules.'}
        with open(args.path,'rb') as stream:data=stream.read((8 << 20)+1)
        result=inspect_obfuscation(data)
        normalized=normalize_file(args.path,args.runtime,args.rkey)
        result['pyarmor']=[]
        for report in normalized:
            pyc=report.pop('pyc',None)
            if args.output:
                if len(normalized)!=1:raise ValueError('Select one payload to export normalized PYC')
                if pyc is None:report['output_skipped']='No complete PYC available'
                else:report['output']=write_new(args.output,pyc)
            result['pyarmor'].append(report)
        return result
    if c == 'native-session':
        from .core import project
        from .core.native_workspace import NativeWorkspace
        if args.action == 'create':
            if not args.report or not args.output:
                raise ValueError('create requires --report REPORT.json and --output NEW.kestrel.json')
            report = read_json(args.report, 32 << 20)
            if report.get('sha256') != project.fingerprint(args.path):
                raise ValueError('Report does not match input')
            document = {'input':args.path, 'state':{'language_reports':[report]}}
        else:
            document = project.load(args.path)
            report = next((r for r in document['state'].get('language_reports', []) if r['backend']=='Ghidra'), None)
            if report is None:
                raise ValueError('Project needs a saved Ghidra report')
        workspace = NativeWorkspace(report, document['state'].get('native_workspace'))
        for address, names in document['state'].get('identifier_aliases', {}).items():
            workspace.state['aliases'].setdefault(address, {}).update(names)
        action = args.action
        if action in ('create','batch','undo','redo'):
            if not args.output or Path(args.output).exists():
                raise ValueError('Choose a new --output project filename')
            if action == 'batch':
                edits = read_json(args.edits) if args.edits else []
                if not isinstance(edits,list) or len(edits)>1000:
                    raise ValueError('Batch must be an array of up to 1000 analysis edits')
                for edit in edits:
                    workspace.edit(**edit)
            elif action == 'undo':workspace.undo()
            elif action == 'redo':workspace.redo()
            document['state']['native_workspace'] = workspace.state
            document['state']['identifier_aliases'] = workspace.state['aliases']
            project.save(args.output, document['input'], document['state'])
            return {'output':args.output,'analysis_only':True,'binary_modified':False}
        if action=='xrefs':return {'references':workspace.xrefs(args.symbol or '')}
        if action=='trace':return workspace.trace(args.function, args.symbol or '')
        if action=='calls':return workspace.calls(args.function)
        if action=='callgraph':return workspace.call_graph(args.function,args.depth).graph
        functions=[f for f in report['functions'] if not args.function or f['address']==args.function]
        if action=='search':
            if not args.query:raise ValueError('search needs --query TEXT')
            return {'matches':[{'address':f['address'],'name':f['name'],'line':i+1,'text':line}
                for f in functions for i,line in enumerate(workspace.render(f['address']).splitlines()) if args.query.casefold() in line.casefold()][:2000]}
        return {'functions':[{'address':f['address'],'name':f['name'],'source':workspace.render(f['address']),
            'types':workspace.state['types'].get(f['address'],{}),'comments':workspace.state['comments'].get(f['address'],{}),
            'structs':workspace.state['structs'].get(f['address'],{})} for f in functions],
            'projection':'User analysis overlays; types/layouts are assumptions, not reanalysis or binary edits'}

    if c == 'patch-native':
        from .core.native_patch import plan, apply
        report = read_json(args.report, 32 << 20)
        source = Path(args.source)
        if source.stat().st_size > 2 << 20:
            raise ValueError('Edited pseudocode exceeds 2 MiB')
        displayed = None
        if args.project:
            from .core.project import load as load_project
            from .core.native_workspace import NativeWorkspace
            document = load_project(args.project)
            if document['sha256'] != report['sha256']:
                raise ValueError('Project differs from the report input')
            workspace = NativeWorkspace(report, document['state'].get('native_workspace'))
            for address, names in document['state'].get('identifier_aliases', {}).items():
                workspace.state['aliases'].setdefault(address, {}).update(names)
            displayed = workspace.render(args.function)
        patch = plan(args.path, report, args.function, source.read_text(encoding='utf-8-sig'), displayed)
        return apply(patch, args.output) if args.output else {'preview': patch, 'input_modified': False}

    if c in ('decompile-native', 'decompile-jvm'):
        from .core.language_backends import analyze_native, analyze_jvm, rename_identifiers
        report = (analyze_native(args.path, args.function, args.max_functions, args.timeout, processor=args.processor, base_address=args.base_address)
                  if c == 'decompile-native' else analyze_jvm(args.path))
        if getattr(args, 'project', None):
            from .core.project import load as load_project
            project = load_project(args.project)
            if report['sha256'] != project['sha256']:
                raise ValueError('Project does not match the input')
            aliases = project['state'].get('identifier_aliases', {})
            for function in report['functions']:
                function['source'] = rename_identifiers(function['source'], aliases.get(function['address'], {}))
        if args.output:
            write_new(args.output, json.dumps(report, ensure_ascii=False, indent=2).encode('utf-8'))
        return report
    if c == 'rename-native':
        from .core import project
        from .core.language_backends import rename_identifiers
        rename_identifiers('', {args.old: args.new})
        document = project.load(args.path)
        reports = document['state'].get('language_reports', [])
        if not any(f['address'] == args.function for r in reports for f in r.get('functions', [])):
            raise ValueError('Function not found in saved project')
        aliases = document['state'].setdefault('identifier_aliases', {}).setdefault(args.function, {})
        original = next((key for key, value in aliases.items() if value == args.old), args.old)
        aliases[original] = args.new
        if Path(args.output).exists():
            raise FileExistsError('Choose a new project filename')
        project.save(args.output, document['input'], document['state'])
        return {'output': args.output, 'analysis_only': True, 'binary_modified': False}

    if c=='credits':
        from .core.credits import credits
        return credits()
    if c=='capabilities':
        from .command_names import CLI_COMMANDS
        from . import __version__
        return {'version':__version__,'commands':sorted(n for n in CLI_COMMANDS if not n.startswith('-')),
                'gui_to_cli':ACTION_MAP,'output':'JSON; binary/text/SVG outputs require a new filename; no sample execution during static inspection'}
    if c=='instructions':
        from .ui.instructions import GUIDE
        return {'instructions':GUIDE,'gui_to_cli':ACTION_MAP}
    if c=='base64':
        from .core.base64_codec import decode_base64
        if args.input:
            if args.input=='-':text=sys.stdin.read((16 << 20)+1)
            else:
                with Path(args.input).open(encoding='utf-8-sig') as source:text=source.read((16 << 20)+1)
        else:text=args.text or ''
        data=decode_base64(text,not args.strict_padding)
        output={'length':len(data),'hex_preview':data[:65536].hex(),'preview_truncated':len(data)>65536,'executed':False}
        try:output['utf8_preview']=data[:65536].decode('utf-8')
        except UnicodeDecodeError:pass
        if args.output:output['output']=write_new(args.output,data)
        return output
    if c in ('values','edit-values'):
        from .core.source_edits import editable_values,change_values
        with tokenize.open(args.path) as f:text=f.read()
        values=editable_values(text)
        if c=='values':return {'values':[dict(index=i,**asdict(value)) for i,value in enumerate(values)],'executed':False}
        changes=read_json(args.changes)
        if not isinstance(changes,list):raise ValueError('Changes must be a JSON list of {index, value} records; value is a Python literal string')
        edits={}
        for item in changes:
            i=item['index']
            if not isinstance(i,int) or not 0<=i<len(values) or not isinstance(item['value'],str):raise ValueError('Invalid value edit')
            edits[(values[i].start,values[i].end)]=item['value']
        changed=change_values(text,edits)
        return {'output':write_new(args.output,changed.encode('utf-8')),'changed':len(edits),'executed':False}
    if c=='scratchpad':
        from .core.pyc import hexdump
        data=bytes.fromhex(args.hex)
        if len(data)>4096:raise ValueError('Scratchpad limit is 4096 bytes')
        out={'length':len(data),'hexdump':hexdump(data)}
        if args.output:out['output']=write_new(args.output,data)
        return out
    if c=='project':
        from .core import project
        if args.action=='read':return project.load(args.path)
        if args.action=='create':
            if not args.input:raise ValueError('project create needs --input INPUT')
            binary=args.input;state=read_json(args.state) if args.state else {'annotations':[],'bookmarks':[],'tabs':[],'sources':[]}
        else:
            document=project.load(args.path);binary=document['input'];state=document['state']
            if not args.state:raise ValueError('project update needs --state JSON_FILE')
            state.update(read_json(args.state))
        target=args.output or (args.path if args.action=='create' else None)
        if not target:raise ValueError('project update saves a new copy; specify --output')
        if Path(target).exists():raise FileExistsError('Project output already exists')
        if not isinstance(state,dict):raise ValueError('Project state must be a JSON object')
        project.save(target,binary,state)
        return {'output':str(Path(target).resolve()),'input':str(Path(binary).resolve())}
    if c=='metadata':
        from .core.metadata import image_fields,pe_fields,edit_image,edit_pe
        data=input_bytes(args)
        is_pe=data.startswith(b'MZ')
        if args.action=='show':
            if is_pe:return {'format':'PE version resources','fields':pe_fields(args.path)}
            from .core.images import inspect_image
            if not args.module:
                result=inspect_image(args.path)
                if result:
                    item=next(e for e in result[1] if e.content_type=='metadata')
                    return {'metadata':json.loads(item.payload),'properties':result[3]}
            fmt,fields=image_fields(data);return {'format':fmt,'fields':fields}
        if not args.output:raise ValueError('Specify a new --output path')
        if args.action=='clean':
            from .core.images import save_clean_png
            save_clean_png(data,args.output)
        else:
            if not args.fields:raise ValueError('metadata edit requires --fields JSON_FILE')
            updates=read_json(args.fields)
            if not isinstance(updates,dict):raise ValueError('Fields must be a JSON object with text values')
            if is_pe:
                if args.module:raise ValueError('PE metadata editing uses the original file, not extracted section bytes')
                fields=pe_fields(args.path);fields.update(updates);edit_pe(args.path,args.output,fields)
            else:
                _,fields=image_fields(data);fields.update(updates);edit_image(data,args.output,fields)
        return {'output':str(Path(args.output).resolve()),'input_modified':False,'signature_note':'Editing PE metadata invalidates existing digital signatures' if is_pe else None}
    if c=='sandbox':
        from .core import sandbox
        if args.action=='status':return {'available':sandbox.available()}
        if not args.path:raise ValueError('Specify an input path')
        if args.action=='report':return sandbox.summarize(Path(args.path))
        if not args.directory:raise ValueError('Specify --directory for the new session')
        config=sandbox.prepare(Path(args.path),Path(args.directory),args.duration)
        out={'configuration':str(config),'sample_executed':False}
        if args.action=='run':
            if not sandbox.available():raise ValueError('Windows Sandbox is unavailable; prepared configuration: '+str(config))
            executable=Path(os.environ.get('WINDIR','C:/Windows'))/'System32/WindowsSandbox.exe'
            process=subprocess.Popen([str(executable),str(config)])
            out.update(pid=process.pid,sample_executed='Guest session launched; see its telemetry report')
        return out
    if c=='backends':
        from .core.detection import backend as die
        from .core.lua_backend import backend as lua
        from .core.managed import backend as ilspy
        if args.action=='status':
            from .core.language_backends import status
            return {**status(), 'die':die(),'unluac':str(lua()) if lua() else None,'ilspy':ilspy()}
        from .core.language_backends import tool_root
        if args.backend=='die':
            from .die_setup import install
            path=install(args.directory or tool_root()/'die')
        elif args.backend in ('ghidra','cfr','jadx'):
            from .core.language_backends import install
            path=install(args.backend, args.directory)
        elif args.backend=='unluac':
            from .lua_setup import install
            path=install(Path(args.directory) if args.directory else tool_root())
        else:raise ValueError('Choose --backend die, unluac, ghidra, cfr or jadx')
        return {'installed':str(path)}
    if c=='build':
        from .core.build import prepare_quick_build,pyinstaller_arguments,resolve_python_modules,validate_sources,python_command
        source=Path(args.path).resolve()
        validate_sources([source,*map(Path,args.module_source)])
        with tokenize.open(source) as f:text=f.read()
        snapshot,folder=prepare_quick_build(text,Path(args.output))
        modules=resolve_python_modules(source,map(Path,args.module_source))
        arguments=pyinstaller_arguments(snapshot,folder,modules)
        arguments[-1:-1]=['--paths',str(source.parent)]
        if args.windowed:arguments.insert(-1,'--windowed')
        command=python_command(args.python)+arguments
        log=folder/'build.log'
        with log.open('wb') as output:
            completed=subprocess.run(command,stdout=output,stderr=output,timeout=600)
        built=folder/(snapshot.stem+'.exe')
        if completed.returncode or not built.is_file():raise ValueError('Build failed; see '+str(log))
        return {'output':write_new(args.output,built.read_bytes()),'log':str(log),'sources':str(snapshot),'executed':False}
    if c=='mcp':
        from .mcp_server import create_server, run_stdio
        run_stdio(create_server(args.root))
        return {'stopped':True}
    if c=='gui':
        if getattr(sys,'frozen',False):command=[str(Path(sys.executable).with_name('Kestrel.exe'))]
        else:command=[sys.executable,'-m','kestrel']
        if args.path:command.append(str(Path(args.path).resolve()))
        child=subprocess.Popen(command,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        return {'pid':child.pid}
    if c=='strip-code':
        from .core.strip_code import strip_unused
        with tokenize.open(args.path) as stream:source=stream.read()
        report=strip_unused(source,closed_world=args.closed_world)
        if args.output:report['output']=write_new(args.output,report['source'].encode('utf-8'))
        return report
    result=load(args.path)
    if c in ('extract-project','extract-bytecode'):
        from .core.project_export import export_project
        return export_project(result,args.directory,mode='source' if c=='extract-project' else 'bytecode',
                              include_dependencies=args.include_dependencies,engine=args.engine)
    if getattr(args, 'report', None):
        from .core.language_backends import report_entries
        from .core.project import fingerprint
        report=read_json(args.report, 32 << 20)
        if report.get('sha256') != fingerprint(args.path):
            raise ValueError('Saved report does not match the input')
        result.entries.extend(report_entries(report))
    from .ui.main_window import available_modes,MODE_KEYS
    from .core.models import Kind
    from .cli import compatible_code
    for item in result.entries:
        if item.code is None and item.container not in ('lua','asar','android','apk-report') and item.kind not in (Kind.NATIVE,Kind.RESOURCE):
            try:item.code=compatible_code(item)
            except (ValueError,TypeError,EOFError,SyntaxError):pass
    if c=='views':return {'entries':[{'name':e.name,'container':e.container,'views':available_modes(e)} for e in result.entries]}
    if c=='export-all':
        root=Path(args.directory).resolve()
        root.mkdir(exist_ok=False)
        exported=[]
        for index,entry in enumerate(result.entries):
            relative=PurePosixPath(entry.name.replace('\\','/'))
            # Keep the original name in the manifest; use safe unique disk names.
            name=''.join(x if x.isalnum() or x in '._-' else '_' for x in relative.name)[:160] or 'resource.bin'
            target=root/f'{index:05d}_{name}'
            write_new(target,entry.payload)
            exported.append({'name':entry.name,'container':entry.container,'file':target.name,'size':len(entry.payload),'confidence':entry.confidence,'provenance':entry.provenance})
        write_new(root/'manifest.json',json.dumps(exported,ensure_ascii=False,indent=2).encode())
        return {'directory':str(root),'entries':exported}
    if c in ('search','xref'):
        found=[]
        for e in result.entries:
            if args.module and e.name!=args.module or args.container and e.container!=args.container:continue
            from .core.analysis_index import search_entry
            if c=='search' and args.decompiled and e.source is None and e.code is not None:
                import types
                if isinstance(e.code,types.CodeType):
                    from .core.recovery import recover
                    recovered=recover(e.code)
                    for line,text in enumerate(recovered.source.splitlines(),1):
                        if args.query.casefold() in text.casefold():found.append({'module':e.name,'container':e.container,'layer':'recovered source','line':line,'text':text[:2000],'confidence':'best-effort recovered text; not an original source/byte offset mapping'})
                        if len(found)>=2000:break
            for match in search_entry(e,args.query,c=='xref'):
                found.append(match)
                if len(found)>=2000:break
            if c=='xref':
                if e.container!='native-analysis' or not e.source:continue
                report=json.loads(e.source)
                for key in ('imports','strings','functions','calls'):
                    for record in report.get(key,[]):
                        if args.query.casefold() in json.dumps(record,ensure_ascii=False).casefold():found.append({'module':e.name,'record_type':key,'record':record})
            if len(found)>=2000:break
        return {'matches':found[:2000],'limit':2000,'confidence':'Record-specific; native function attribution remains guessed'}
    if c=='functions' and not args.module:
        recovered=[e for e in result.entries if e.container in ('native-code','jvm-code')]
        if recovered:
            return {'functions':[{'name':e.name, **e.provenance} for e in recovered]}
    entry=member(result,args.module,args.container)
    if c=='export':
        if entry.content_type=='image' and not entry.payload and entry.origin_path and entry.size:
            import shutil
            with open(entry.origin_path,'rb') as source, open(args.output,'xb') as destination:
                shutil.copyfileobj(source,destination,1 << 20)
            return {'output':str(Path(args.output).resolve()),'name':entry.name,'file_backed':True}
        return {'output':write_new(args.output,entry.payload),'name':entry.name,'provenance':entry.provenance}
    if c=='functions' and entry.content_type == 'text' and Path(entry.name).suffix.lower() in ('.js','.mjs','.cjs','.jsx','.ts','.tsx'):
        from .core.javascript import symbols
        return {'symbols':symbols(entry.source or '')}
    if c=='functions':
        from .cli import compatible_code
        from .core.flow import scopes
        return {'scopes':[name for name,code in scopes(compatible_code(entry))]}
    if c=='image-preview':
        if entry.content_type=='svg':
            app=qt_app()
            from .ui.svg_preview import render_svg
            image=render_svg(entry.payload)
            if image.isNull():raise ValueError('SVG is invalid, contains external resources or exceeds the preview limits')
            from PySide6.QtCore import QBuffer,QIODevice
            buffer=QBuffer();buffer.open(QIODevice.WriteOnly)
            if not image.save(buffer,'PNG'):raise ValueError('PNG preview failed')
            data=bytes(buffer.data())
        else:
            from .core.images import preview_image
            source = io.BytesIO(entry.payload) if entry.payload else entry.origin_path
            data, details = preview_image(source, args.crop)
            if data is None:
                return {'preview_skipped': True, **details, 'input_modified': False}
            return {'output':write_new(args.output,data),'format':'PNG', **details, 'input_modified':False}
        return {'output':write_new(args.output,data),'format':'PNG','input_modified':False}
    if c=='audio-play':
        if entry.content_type!='audio':raise ValueError('Select a recognized audio entry')
        if not 1<=args.seconds<=120:raise ValueError('Playback duration must be 1–120 seconds')
        app=qt_app()
        from PySide6.QtCore import QBuffer,QIODevice,QEventLoop,QTimer
        from PySide6.QtMultimedia import QMediaPlayer,QAudioOutput
        player=QMediaPlayer();output=QAudioOutput();player.setAudioOutput(output)
        buffer=QBuffer();buffer.setData(entry.payload);buffer.open(QIODevice.ReadOnly);player.setSourceDevice(buffer)
        loop=QEventLoop();player.errorOccurred.connect(loop.quit)
        player.mediaStatusChanged.connect(lambda status:loop.quit() if status==QMediaPlayer.EndOfMedia else None)
        QTimer.singleShot(args.seconds*1000,loop.quit);player.play();loop.exec();player.stop()
        if player.error()!=QMediaPlayer.NoError:raise ValueError(player.errorString())
        return {'played':entry.name,'maximum_seconds':args.seconds}
    if c=='view':
        mode=args.mode
        if mode=='source' and entry.container in ('native-code','jvm-code'):
            mode='pseudocode' if entry.container=='native-code' else 'java'
        if mode=='source':mode='lua' if entry.container=='lua' else 'text' if entry.content_type in ('text','detection') else 'approx'
        if mode == 'text' and args.text_page is not None:
            return text_page(entry.payload, args.text_page)
        allowed={MODE_KEYS[name] for name in available_modes(entry)}
        if mode not in allowed:raise ValueError('View unavailable. Use views to list applicable views for this entry')
        if mode=='graph':
            if not args.output:raise ValueError('view --mode graph requires --output GRAPH.svg; use graph for JSON')
            return {'output':graph_svg(entry,args.output,args.scope)}
        if mode in ('image','audio'):
            if not args.output:raise ValueError('Use --output to export the original image/audio, image-preview for PNG, or audio-play')
            return {'output':write_new(args.output,entry.payload),'content_type':entry.content_type}
        if mode=='blob':
            from .core.blob_evidence import facts
            return {'measurements':entry.evidence or facts(entry.payload),'provenance':entry.provenance,'confidence':entry.confidence}
        if mode=='detection':return json.loads(entry.source)
        from .core.analysis import RenderTask
        from .core.decompiler import RecoveryDecompiler
        rendered=replace(entry)
        if mode in ('bytecode','approx') and rendered.code is None:
            from .cli import compatible_code
            rendered.code=compatible_code(rendered)
        text,warnings=RenderTask(rendered,mode,RecoveryDecompiler(args.engine))._render()
        if args.output:return {'output':write_new(args.output,text.encode('utf-8')),'warnings':warnings}
        return {'text':text,'warnings':warnings,'mode':mode,'executed':False}
    raise ValueError('Unsupported command')


def text_page(data, page):
    size = 256 * 1024
    pages = max(1, (len(data) + size - 1) // size)
    if not 0 <= page < pages:
        raise ValueError('Text page out of range')

    def boundary(pos):
        pos = min(pos, len(data))
        for _ in range(3):
            if pos == len(data) or data[pos] & 0xc0 != 0x80:
                break
            pos += 1
        return pos

    start, end = boundary(page * size), boundary((page + 1) * size)
    chunk = data[start:end]
    text = chunk.decode('utf-8-sig' if page == 0 else 'utf-8', errors='replace')
    warnings = ['Binary or non-UTF-8 data. Invalid characters are shown as �.'] if '\x00' in text or '�' in text else []
    return {'text': text.replace('\x00', '␀'), 'page': page, 'pages': pages,
            'offset': start, 'end': end, 'mode': 'text', 'executed': False, 'warnings': warnings}
