"""Bounded image decoding and transformations. Receives bytes, never file paths."""
import base64
import io
import json
import sys
import warnings
from PIL import Image, ImageChops, ImageDraw, PngImagePlugin

Image.MAX_IMAGE_PIXELS = 16_000_000
warnings.simplefilter('error', Image.DecompressionBombWarning)

def decode(data):
    im = Image.open(io.BytesIO(data))
    if im.format not in ('PNG', 'JPEG', 'WEBP'):
        raise ValueError('Only PNG, JPEG and WebP images are supported.')
    im.load()
    return im

def inspect(data):
    im = decode(data)
    meta = {str(k): str(v)[:2000] for k, v in im.info.items() if k not in ('exif', 'icc_profile')}
    meta.update({f'exif:{k}': str(v)[:2000] for k, v in im.getexif().items()})
    return {'format': im.format, 'width': im.width, 'height': im.height, 'mode': im.mode, 'metadata': meta}

def run(req):
    op = req['op']
    if op == 'seed':
        images = []
        for index in range(4):
            im = Image.new('RGB', (960, 600), '#182c3c')
            draw = ImageDraw.Draw(im)
            colors = [('#d4a782','#264652','#648576'),('#8aafba','#24483e','#507e55'),('#bba8c6','#343b55','#65728a'),('#d6aa68','#493b39','#8e6a50')][index]
            for y in range(600):
                f = y / 600
                draw.line((0,y,960,y), fill=(int(20+80*(1-f)),int(40+70*(1-f)),int(55+65*(1-f))))
            draw.ellipse((640,65,735,160), fill=colors[0])
            draw.polygon([(0,420),(160,180),(355,430),(525,220),(790,490),(960,310),(960,600),(0,600)],fill=colors[1])
            draw.polygon([(0,520),(240,360),(440,540),(720,325),(960,500),(960,600),(0,600)], fill=colors[2])
            draw.rectangle((0,545,960,600),fill='#16323c')
            b=io.BytesIO(); im.save(b,format='PNG',pnginfo=png_meta({'Author':'ImageGuard Laboratory','Description':'Generated demonstration landscape'}))
            images.append(base64.b64encode(b.getvalue()).decode())
        return images
    data = base64.b64decode(req['data'])
    if op == 'inspect':
        return inspect(data)
    if op == 'compare':
        a=decode(data).convert('RGBA'); b=decode(base64.b64decode(req['other'])).convert('RGBA')
        if a.size != b.size:
            return {'pixels_equal':False,'changed_pixels':None,'changed_percent':100,'dimensions_changed':True}
        diff=ImageChops.difference(a,b)
        bands=diff.split(); mask=ImageChops.lighter(ImageChops.lighter(bands[0],bands[1]),ImageChops.lighter(bands[2],bands[3]))
        hist=mask.histogram(); changed=a.width*a.height-hist[0]
        heat=Image.new('RGB',a.size,'#111c26'); heat.paste('#ff536a', mask=mask.point(lambda x:255 if x else 0))
        heat.thumbnail((960,600)); out=io.BytesIO(); heat.save(out,format='PNG')
        return {'pixels_equal':changed==0,'changed_pixels':changed,'changed_percent':round(100*changed/(a.width*a.height),6),'dimensions_changed':False,'difference_image':base64.b64encode(out.getvalue()).decode()}
    if op == 'attack':
        kind=req['kind']; p=req.get('params',{}); im=decode(data); out=io.BytesIO()
        if kind=='corruption':
            count=max(1,min(int(p.get('bytes',16)),256,len(data)))
            altered=bytearray(data)
            for i in range(count): altered[i] ^= 255
            return {'data':base64.b64encode(altered).decode(),'extension':'bin'}
        if kind=='replacement':
            replacement=base64.b64decode(req['replacement']); info=inspect(replacement)
            return {'data':base64.b64encode(replacement).decode(),'extension':info['format'].lower()}
        if kind=='pixel':
            im=im.convert('RGB'); x=max(0,min(int(p.get('x',100)),im.width-1)); y=max(0,min(int(p.get('y',100)),im.height-1)); size=max(1,min(int(p.get('size',40)),512))
            ImageDraw.Draw(im).rectangle((x,y,min(im.width-1,x+size-1),min(im.height-1,y+size-1)),fill=p.get('color','#ff4560'))
            im.save(out,format='PNG',pnginfo=png_meta(inspect(data)['metadata'])); ext='png'
        elif kind=='metadata':
            if im.format=='PNG':
                meta=inspect(data)['metadata']; meta.update({k:str(p.get(k,''))[:500] for k in ('Author','Description','Timestamp')}); im.save(out,format='PNG',pnginfo=png_meta(meta)); ext='png'
            elif im.format=='JPEG':
                # Preserve the exact JPEG pixel stream: insert a COM segment after SOI.
                comment=json.dumps({k:str(p.get(k,''))[:500] for k in ('Author','Description','Timestamp')}).encode()
                result=data[:2]+b'\xff\xfe'+(len(comment)+2).to_bytes(2,'big')+comment+data[2:]
                return {'data':base64.b64encode(result).decode(),'extension':'jpg'}
            else: raise ValueError('Metadata simulation supports PNG and JPEG. Convert WebP first.')
        elif kind=='compression':
            im.convert('RGB').save(out,format='JPEG',quality=max(1,min(int(p.get('quality',30)),95))); ext='jpg'
        elif kind=='conversion':
            ext=str(p.get('format','PNG')).upper()
            if ext not in ('PNG','JPEG'): raise ValueError('Choose PNG or JPEG.')
            im.convert('RGB').save(out,format=ext); ext='png' if ext=='PNG' else 'jpg'
        else: raise ValueError('Unknown attack.')
        return {'data':base64.b64encode(out.getvalue()).decode(),'extension':ext}
    raise ValueError('Unknown operation.')

def png_meta(meta):
    result=PngImagePlugin.PngInfo()
    for key,value in meta.items(): result.add_text(str(key),str(value))
    return result

if __name__=='__main__':
    try: print(json.dumps({'ok':True,'result':run(json.load(sys.stdin))}))
    except Exception as exc: print(json.dumps({'ok':False,'error':str(exc)[:300]}))
