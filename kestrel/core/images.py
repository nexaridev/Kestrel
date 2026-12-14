"""Image metadata, container bytes, and clean-copy export."""
import hashlib
import io
import json
from pathlib import Path
import struct
from datetime import datetime, timezone
from PIL import Image, ExifTags, ImageOps, IptcImagePlugin, UnidentifiedImageError
from .models import ModuleEntry, Kind, Status

MAX_FILE = 64 << 20
MAX_PIXELS = 16_000_000


def readable(value, depth=0):
    if depth > 6:
        return "Nested metadata depth limit"
    if isinstance(value,bytes):
        return {"bytes":len(value),"hex_preview":value[:1024].hex(),"preview_truncated":len(value)>1024}
    if isinstance(value,dict):
        return {str(k):readable(v,depth+1) for k,v in list(value.items())[:2000]}
    if isinstance(value,(tuple,list)):
        return [readable(v,depth+1) for v in value[:2000]]
    if value is None or isinstance(value,(str,int,float,bool)):
        return value[:20000] if isinstance(value,str) else value
    return str(value)[:20000]


def inspect_image(path):
    path=Path(path)
    try:
        image=Image.open(path)
    except UnidentifiedImageError:
        return None
    with image:
        limited = path.stat().st_size > MAX_FILE
        data = b'' if limited else path.read_bytes()
        digest = hashlib.sha256()
        with path.open('rb') as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b''):
                digest.update(chunk)
        stat=path.stat()
        warnings=[]
        if limited:
            warnings.append("Full container inspection skipped above 64 MiB; dimensions, hash and header metadata remain available.")
        if image.format=='PNG':
            if image.width*image.height<=MAX_PIXELS:
                try:image.load()  # PNG text may legally follow the IDAT stream.
                except (OSError,ValueError,SyntaxError) as exc:warnings.append('Trailing PNG metadata could not be decoded: '+str(exc))
            else:
                warnings.append('Trailing PNG text decode skipped above the 16-megapixel limit; raw chunks remain available.')
        metadata={"format":image.format,"width":image.width,"height":image.height,"mode":image.mode,
            "frames":getattr(image,'n_frames',1),"file_bytes":stat.st_size,"sha256":digest.hexdigest(),
            "modified_utc":datetime.fromtimestamp(stat.st_mtime,timezone.utc).isoformat(),"image_info":readable(image.info)}
        for key in ('xmp','XML:com.adobe.xmp'):
            if key in image.info:
                value=image.info[key]
                metadata['XMP']=value.decode('utf-8','backslashreplace')[:20000] if isinstance(value,bytes) else str(value)[:20000]
        entries=[]
        def entry(name,payload,content_type=''):
            entries.append(ModuleEntry(name,Kind.RESOURCE,'image',payload=payload,size=len(payload),status=Status.EXTRACTED,content_type=content_type,origin_path=str(path.resolve())))
        entry(path.name,data,'image')
        entries[-1].size = stat.st_size
        if limited:
            entries[-1].notes = 'Original image is file-backed; full container bytes were not loaded.'
        try:
            exif=image.getexif()
            metadata['EXIF']={ExifTags.TAGS.get(k,str(k)):readable(v) for k,v in exif.items()}
            for tag,label,names in [(34853,'GPS',ExifTags.GPSTAGS),(34665,'EXIF details',ExifTags.TAGS),(40965,'Interoperability',ExifTags.TAGS)]:
                values=exif.get_ifd(tag)
                if values:
                    metadata[label]={names.get(k,str(k)):readable(v) for k,v in values.items()}
            iptc=IptcImagePlugin.getiptcinfo(image)
            if iptc:
                metadata['IPTC']=readable(iptc)
        except (ValueError, OSError, SyntaxError, TypeError, KeyError) as exc:
            warnings.append('Some metadata could not be parsed: '+str(exc))
        for key,value in image.info.items():
            if isinstance(value,bytes):
                entry('Metadata bytes - '+str(key),value)
        chunks=[]
        if data.startswith(b'\x89PNG\r\n\x1a\n'):
            offset=8
            while offset+12 <= len(data) and len(chunks)<10000:
                length,=struct.unpack_from('!I',data,offset)
                end=offset+length+12
                if end>len(data):
                    warnings.append('Truncated PNG chunk')
                    break
                kind=data[offset+4:offset+8].decode('ascii','replace')
                chunks.append({'type':kind,'offset':offset,'bytes':end-offset})
                if kind not in ('IDAT','IHDR','IEND'):
                    entry(f'PNG {kind} @0x{offset:x}',data[offset:end])
                offset=end
                if kind=='IEND':
                    if end<len(data):
                        entry('Trailing bytes after PNG image',data[end:])
                    break
            metadata['PNG chunks']=chunks
        elif data.startswith(b'\xff\xd8'):
            offset=2
            while offset+4<=len(data) and len(chunks)<10000:
                if data[offset]!=255:
                    break
                while offset+1<len(data) and data[offset+1]==255:
                    offset+=1
                marker=data[offset+1]
                if marker==0xda:
                    end=data.find(b'\xff\xd9',offset+2)
                    if end>=0 and end+2<len(data):
                        entry('Trailing bytes after JPEG image',data[end+2:])
                    break
                if marker==0xd9:
                    break
                if marker==1 or 0xd0<=marker<=0xd7:
                    offset+=2
                    continue
                length,=struct.unpack_from('!H',data,offset+2)
                end=offset+2+length
                if length<2 or end>len(data):
                    warnings.append('Truncated JPEG segment')
                    break
                chunks.append({'marker':f'0x{marker:02x}','offset':offset,'bytes':end-offset})
                if 0xe0<=marker<=0xef or marker==0xfe:
                    entry(f'JPEG metadata 0x{marker:02x} @0x{offset:x}',data[offset:end])
                offset=end
            metadata['JPEG segments']=chunks
        report=json.dumps(metadata,ensure_ascii=False,indent=2).encode('utf-8')
        entry('Image metadata.json',report,'metadata')
        return 'Image '+str(image.format),entries,warnings,{'Dimensions':f'{image.width} × {image.height}',
            'Image mode':image.mode,'SHA-256':metadata['sha256'],'File bytes':str(stat.st_size),
            'Metadata coverage':'Recognized fields, original bytes and PNG/JPEG container records. Unknown formats and steganography may require further analysis.'}


def save_clean_png(payload, destination, description=''):
    destination=Path(destination)
    if destination.suffix.lower()!='.png':
        raise ValueError('Choose a new .png filename')
    with Image.open(io.BytesIO(payload)) as image:
        if image.width*image.height>MAX_PIXELS:
            raise ValueError('Image exceeds the 16-megapixel export limit')
        if getattr(image,'n_frames',1)>1:
            raise ValueError('Animated/multiframe export requires choosing a frame first')
        oriented=ImageOps.exif_transpose(image)
        pixels=oriented.convert('RGBA')
        clean=Image.new('RGBA',pixels.size)
        clean.paste(pixels)
        options={}
        if description:
            from PIL.PngImagePlugin import PngInfo
            info=PngInfo()
            info.add_itxt('Description',description)
            options['pnginfo']=info
        with destination.open('xb') as stream:
            clean.save(stream,format='PNG',**options)


def preview_image(source, crop=None):
    """Decode in the CLI worker, never in the renderer; bound output and decode size."""
    with Image.open(source) as image:
        width, height = image.size
        if width * height > 128_000_000:
            return None, {'width': width, 'height': height, 'note': 'Preview skipped above the 128 MP decode budget. Header metadata and SHA-256 remain available.'}
        if crop is not None:
            left, top, right, bottom = crop
            if not (0 <= left < right <= width and 0 <= top < bottom <= height):
                raise ValueError('Crop must lie inside the original image')
            image = image.crop(crop)
        else:
            image.draft('RGB', (2048, 2048))
        image.thumbnail((2048, 2048), Image.Resampling.LANCZOS)
        preview = ImageOps.exif_transpose(image).convert('RGBA')
        output = io.BytesIO()
        preview.save(output, format='PNG')
        return output.getvalue(), {'width': width, 'height': height, 'preview_width': preview.width, 'preview_height': preview.height, 'downscaled': preview.size != (width, height)}
