"""Native CAP formatting, feed collection and direct EMnet multicast delivery."""
from __future__ import annotations
import collections,copy,datetime as dt,hashlib,ipaddress,json,logging,math,pathlib,re,socket,sqlite3,ssl,time
import urllib.error,urllib.parse,urllib.request,xml.etree.ElementTree as ET
from xml.sax.saxutils import escape
import emnet_protocol as em
import emnet_format as fmt

CAP='urn:oasis:names:tc:emergency:cap:1.2'
ATOM='http://www.w3.org/2005/Atom'
UTC=dt.timezone.utc
MAX_DOWNLOAD=16*1024*1024
EXPIRED_DOCUMENTS=collections.OrderedDict()
MAX_EXPIRED_DOCUMENTS=1024
class FeedDocuments(list):
    failures=0
def local(tag):return tag.rsplit('}',1)[-1]
def value(node,name,default=''):
    return next((x.text or '' for x in node if local(x.tag)==name),default)
def children(node,name):return [x for x in node if local(x.tag)==name]
def parse_time(text,default=None):
    return dt.datetime.fromisoformat(text.replace('Z','+00:00')).astimezone(UTC) if text else default
def parse_cap(raw):
    """Extract required CAP identity and the first English info block, or first info.

    Returns a dict including the parsed XML tree, SAME event/counties and UGCs.
    This is extraction, not CAP schema validation or signature verification.
    """
    if len(raw)>MAX_DOWNLOAD or b'<!DOCTYPE' in raw.upper():raise ValueError('Invalid CAP XML')
    # The legacy exporter writes significant literal CR bytes inside text fields.
    # Protect them from XML's normal CR-to-LF normalization when replaying native CAP.
    if b'OriginatingSystem' in raw:
        raw_for_parse=re.sub(rb'(<(?:description|instruction|value|headline)(?:\s[^>]*)?>)(.*?)(</(?:description|instruction|value|headline)>)',
            lambda m:m[1]+m[2].replace(b'\r',b'&#13;')+m[3],raw,flags=re.S)
    else:raw_for_parse=raw
    root=ET.fromstring(raw_for_parse)
    alert=next((x for x in root.iter() if local(x.tag)=='alert'),None)
    if alert is None:raise ValueError('No CAP alert')
    infos=children(alert,'info')
    info=next((x for x in infos if value(x,'language','en-US').lower().startswith('en')),infos[0] if infos else None)
    if info is None:
        if value(alert,'msgType') not in ('Cancel','Ack','Error'):raise ValueError('CAP alert has no info block')
        info=ET.Element('info')
    codes=[];nws_codes=[];same=[];ugc=[]
    for item in children(info,'eventCode'):
        if value(item,'valueName').strip().upper()=='SAME':codes.append(value(item,'value').strip().upper())
        if value(item,'valueName').strip().upper()=='NATIONALWEATHERSERVICE':nws_codes.append(value(item,'value').strip().upper())
    for area in children(info,'area'):
        for geo in children(area,'geocode'):
            name=value(geo,'valueName').upper();vals=re.split(r'[,;\s]+',value(geo,'value'))
            if name=='SAME':same.extend(x for x in vals if re.fullmatch(r'\d{6}',x))
            if name=='UGC':ugc.extend(x for x in vals if re.fullmatch(r'[A-Z]{2}[CZ]\d{3}',x))
    out={name:value(alert,name) for name in ('identifier','sender','sent','status','msgType','scope','references')}
    if not all(out[x] for x in ('identifier','sender','sent','status','msgType','scope')):raise ValueError('Missing required CAP fields')
    out.update({name:value(info,name) for name in ('headline','event','description','instruction','effective','onset','expires','language','senderName')})
    out.update(event_code=next((x for x in codes if re.fullmatch('[A-Z]{3}',x)),''),
               nws_event_code=next((x for x in nws_codes if re.fullmatch('[A-Z]{3}',x)),''),
               same=list(dict.fromkeys(same)),ugc=list(dict.fromkeys(ugc)),root=root,alert=alert,info=info,raw=raw)
    return out

def caption(alert):return alert['headline'] or alert['event'] or 'CAP message'
def speech(alert):
    """Use description (headline/event fallback), then instruction, as spoken text."""
    return '\n\n'.join(x for x in (alert['description'] or caption(alert),alert['instruction']) if x)
def cmf_text(value):
    # Prevent untrusted free text from creating new CMF tag lines.
    return re.sub(r'(?m)^(A\d{5}:)',r' \1',value.replace('\r\n','\n').replace('\r','\n')).replace('\n','\r\n')

def eas_blocked(params):
    return any('EAS' in re.split(r'[,;\s]+',text.strip().upper())
               for name,values in params.items() if name.strip().upper()=='BLOCKCHANNEL' for text in values)


def remove_eas_blockchannel(info):
    """Modify only the forwarded copy, preserving other blocked channels."""
    for node in list(info):
        if local(node.tag)!='parameter' or value(node,'valueName').strip().upper()!='BLOCKCHANNEL':continue
        values=re.split(r'[,;\s]+',value(node,'value').strip())
        if not any(text.upper()=='EAS' for text in values):continue
        remaining=[text for text in values if text and text.upper()!='EAS']
        if not remaining:info.remove(node)
        else:
            field=next(x for x in node if local(x.tag)=='value')
            field.text=' '.join(remaining)


def matches_weather_event(alert,config):
    allowed=config.get('events',['*'])
    code=alert.get('nws_event_code') or alert['event_code']
    return allowed==['*'] or code in allowed


def decoder_xml(raw, same_header='', origin='', sender='', presentation=None, message_id=None):
    """Serialize the archived EMnet EDXL/CAP layout using the same display fields.

    Original CAP stays in the server spool, not as an extra Message Manager attachment.
    Only the selected info block is adapted; source resources are not downloaded.
    """
    parsed=parse_cap(raw);p=presentation
    if p is None:
        p=fmt.presentation(parsed,'weather' if origin=='WXR' else 'inbox')
        if sender:p['sender']=sender
        if origin:p['origin']=origin
    alert=copy.deepcopy(parsed['alert']);info=next((x for x in alert if local(x.tag)=='info' and value(x,'language','en-US')==value(parsed['info'],'language','en-US')),None)
    q=lambda name:'{'+CAP+'}'+name
    def set_value(parent,name,text):
        node=next((x for x in parent if local(x.tag)==name),None)
        if node is None:node=ET.SubElement(parent,q(name))
        node.text=text
    xml_zone=fmt.ZoneInfo(p['timezone']) if p['origin']=='WXR' else UTC
    for node in alert.iter():
        if local(node.tag) in ('sent','effective','onset','expires') and node.text:
            node.text=parse_time(node.text).astimezone(xml_zone).isoformat(timespec='seconds')
    for parent in alert.iter():
        for child in list(parent):
            if child.tag=='{http://www.w3.org/2000/09/xmldsig#}Signature':parent.remove(child)
    if p['origin']=='WXR' and message_id is not None:
        stamp=parse_time(parsed['sent']).astimezone(fmt.ZoneInfo(p['timezone'])).isoformat(timespec='seconds')
        set_value(alert,'identifier',f"{p['sender']}_{message_id}_{stamp}")
        set_value(alert,'sender','Comlabs-Weather-server')
    if info is not None:
        if p.get('bypass_eas_blockchannel',False):
            for forwarded_info in alert.iter():
                if local(forwarded_info.tag)=='info':remove_eas_blockchannel(forwarded_info)
        # Some custom feeds omit required CAP info fields. The old receiver
        # rejects such XML, then misleadingly labels the outer delivery a repeat.
        # Repair only the compatibility copy; preserve source CAP in the spool.
        for name,fallback in (('category','Other'),('event','CAP message'),
                              ('urgency','Unknown'),('severity','Unknown'),('certainty','Unknown')):
            if not value(info,name).strip():set_value(info,name,fallback)
        if p['origin']=='WXR' and p['exclude_marine']:
            for area in list(info):
                if local(area.tag)!='area':continue
                geos=[x for x in area if local(x.tag)=='geocode']
                removed=False
                for geo in geos:
                    name=value(geo,'valueName').upper();text=value(geo,'value')
                    codes=re.split(r'[,;\s]+',text)
                    if name=='SAME':land=[x for x in codes if re.fullmatch(r'\d{6}',x) and fmt.is_land_same(x)]
                    elif name=='UGC':land=[x for x in codes if x[:2] not in fmt.MARINE_UGC]
                    else:continue
                    if land!=codes:
                        removed=True
                        if land:set_value(geo,'value',' '.join(land))
                        else:area.remove(geo)
                if removed and not any(local(x.tag)=='geocode' for x in area):info.remove(area)
        set_value(info,'headline',p['subject']);set_value(info,'description',p['body'])
        if p['origin']=='WXR':
            set_value(info,'event',p['event_name']);set_value(info,'senderName','Weather Server')
        # Description already contains instruction; avoid reciting it twice.
        for node in list(info):
            if local(node.tag)=='instruction':info.remove(node)
        if same_header:
            set_value(info,'effective',p['start'].astimezone(xml_zone).isoformat(timespec='seconds'))
            set_value(info,'expires',p['end'].astimezone(xml_zone).isoformat(timespec='seconds'))
        params={
            'OriginatingSystem':'EMnet','ShortText':p['short'],'MessagePriority':'3',
            'EASHeader':same_header,'ReceiptsRequested':'Yes','EAS-ORG':p['origin'],
            'OriginationCode':p['origin'],'StationID':p['station'],'SirenDuration':'0',
            'VoiceRepeat':'0','AlertTone':'EAS 2 Tone' if same_header else 'None',
            'AudioSource':'Text To Speech','NWSText':p['bulletin'],'UGC':p['ugc'],
            'PVTEC':p['vtec'],'HVTEC':p['hvtec'],'EASText':p['tts'],'CMAMtext':p['short'],
            'AssignedAddress':p['sender'],'UserName':p['author']}
        if not same_header:
            for key in ('EASHeader','EAS-ORG','OriginationCode','StationID'):params.pop(key)
        # Same known order as native Weather exports; retain source-specific extras.
        existing=fmt.parameters(info)
        for node in list(info):
            if local(node.tag)=='parameter':info.remove(node)
        at=next((i for i,x in enumerate(info) if local(x.tag) in ('resource','area')),len(info))
        values=list(params.items())+[(k,v) for k,vs in existing.items() if k not in params and k not in ('EASHeader','EAS-ORG','OriginationCode','StationID') for v in vs]
        for name,text in values:
            if text=='' and name in ('NWSText','UGC','PVTEC','HVTEC'):continue
            node=ET.Element(q('parameter'));ET.SubElement(node,q('valueName')).text=name
            ET.SubElement(node,q('value')).text=text;info.insert(at,node);at+=1
    # Reorder CAP fields to the sequence seen in native XML exports.
    if info is not None:
        order=['language','category','event','responseType','urgency','severity','certainty','audience','eventCode','effective','onset','expires','senderName','headline','description','web','contact','parameter','resource','area']
        info[:]=sorted(info,key=lambda x:order.index(local(x.tag)) if local(x.tag) in order else len(order))
    ET.indent(alert,space='   ',level=4);ET.register_namespace('',CAP)
    embedded=ET.tostring(alert,encoding='unicode',short_empty_elements=False)
    # Literal text CRs are part of the old export; keep them byte-for-byte.
    embedded=embedded.replace('&#13;','\r')
    sent=value(alert,'sent');fields={'distributionID':value(alert,'identifier'),'senderID':value(alert,'sender'),
        'dateTimeSent':sent,'distributionStatus':parsed['status'],'distributionType':'Report',
        'combinedConfidentiality':'UNCLASSIFIED AND NOT SENSITIVE'}
    head='<?xml version="1.0" encoding="ISO-8859-1" ?>\n<EDXLDistribution xmlns="urn:oasis:names:tc:emergency:EDXL:DE:1.0">\n'
    head+=''.join(f'   <{name}>{escape(text)}</{name}>\n' for name,text in fields.items())
    text=(head+'   <contentObject>\n      <contentDescription>CAP message from EMnet node '+escape(p['sender'])+'</contentDescription>\n      <xmlContent>\n         <embeddedXMLContent>\n            '+embedded+'\n         </embeddedXMLContent>\n      </xmlContent>\n   </contentObject>\n</EDXLDistribution>\n')
    # Add LF's CR partner without rewriting literal CRCR bulletin line endings.
    text=re.sub(r'(?<!\r)\n','\r\n',text)
    return text.encode('iso-8859-1',errors='xmlcharrefreplace')


def eas_skip_reason(alert,folder,native_eas=True,formatting=None):
    """Share the exact EAS eligibility decision between collection and packaging."""
    options=formatting or {}
    if not native_eas:return 'EAS audio is disabled'
    if alert['msgType'] not in ('Alert','Update'):return 'CAP message type is not Alert or Update'
    code=alert['event_code']
    if not code or code=='NWS':return 'No usable SAME event code'
    if code not in fmt.NAMES['events']:return 'SAME event is unsupported by this receiver'
    codes=alert['same']
    if folder=='weather' and options.get('exclude_marine',True):codes=[c for c in codes if fmt.is_land_same(c)]
    if not codes:return 'No usable SAME locations'
    if eas_blocked(fmt.parameters(alert['info'])) and not options.get('bypass_eas_blockchannel',False):
        return 'CAP blocks the EAS channel'
    return None


def package(raw:bytes,folder:str,message_id:int,recipient:str,native_eas:bool=True,formatting=None,weather=None)->bytes:
    """Build a native-looking EEM; no network IO. Original source stays in the spool."""
    alert=parse_cap(raw);alert.update(weather or {})
    if folder=='weather' and (formatting or {}).get('exclude_marine',True):
        alert['same']=[x for x in alert['same'] if fmt.is_land_same(x)]
        alert['ugc']=[x for x in alert['ugc'] if x[:2] not in fmt.MARINE_UGC]
    p=fmt.presentation(alert,folder,formatting)
    p['bypass_eas_blockchannel']=bool((formatting or {}).get('bypass_eas_blockchannel',False))
    template=em.read_message(em.make_bench_message(folder,message_id,recipient));header=bytearray(template['header'])
    header[9:42]=em.fixed(p['sender'],33)
    header[92:109]=em.fixed(p['author'],17)
    header[109:190]=em.fixed(p['subject'].encode('ascii',errors='replace').decode()[:80],81)
    put=lambda offset,v:em.struct.pack_into('<I',header,offset,v)
    for offset in (0xc0,0xc4):put(offset,int(parse_time(alert['sent']).timestamp()))
    put(0xd0,int(max(p['expires'],p['end']).timestamp()))
    strings={0x154:p['language'],0x144:p['tts'],0x148:p['short']}
    for offset,key in ((0x134,'bulletin'),(0x138,'ugc'),(0x13c,'vtec'),(0x140,'hvtec')):
        if p[key]:strings[offset]=p[key]
    same_header='';attachments=[]
    activate=eas_skip_reason(alert,folder,native_eas,formatting) is None
    if activate:
        minutes=p['minutes'];duration=f'{minutes//60:02d}{minutes%60:02d}'
        same_header=f"ZCZC-{p['origin']}-{alert['event_code']}-"+'-'.join(alert['same'])+f"+{duration}-{p['start'].strftime('%j%H%M')}-{p['station']}-"
        strings.update({0x10c:alert['event_code'],0x110:same_header,0x114:p['station']})
        put(0xf8,1);put(0x118,int(p['start'].strftime('%j%H%M')));put(0x11c,minutes)
        header[0x109]=1;header[0x161]=1
        header[0x128]=int(folder=='weather');header[0x12c]=1 if folder=='weather' else 2
        header[0x130]=1;header[0x131]=1;header[0x132]=int(folder=='weather')
        codes=alert['same'];code_list=','.join(codes)
        # CMF tag ordering matches the original exports, including NWS-specific tags.
        fields={
          'A00002':str(message_id),'A00004':'Comlabs-Weather-server' if folder=='weather' else 'IPAWS',
          'A00006':'EMnet','A00008':p['start'].astimezone(fmt.ZoneInfo(p['timezone'])).strftime('%a %m/%d/%Y %H:%M (GMT)'),
          'A00012':f'FIPS ({len(codes)}) '+code_list,'A00014':p['subject'],'A00016':p['body'],
          'A00018':'(0) ','A00020':'3','A00022':p['author'],'A00024':'No','A00026':'Yes',
          'A00028':'Default','A00030':'Default','A00032':'Default','A00100':same_header,
          'A00102':p['origin'],'A00104':alert['event_code'],'A00036':'EAS','A00038':p['language'],
          'A00106':f'({len(codes)}) '+code_list,'A00108':f'{minutes//60:02d}:{minutes%60:02d}',
          'A00110':p['start'].strftime('%j%H%M'),'A00112':p['station'],'A00114':'(0) ',
          'A00116':'(NO) 00:00:00','A00118':'(NO) 0'}
        for tag,key in (('A00132','bulletin'),('A00126','ugc'),('A00128','vtec'),('A00130','hvtec')):
            if p[key]:fields[tag]=p[key]
        fields.update({'A00134':'(YES) EAS 2 TONE','A00136':'(YES) TEXT TO SPEECH','A00138':p['tts'],'A00140':p['short']})
        def safe(text):return re.sub(r'(?m)^(A\d{5}:)',r' \1',text)
        cmf=''.join(f'{key}: {safe(val)}\r\n' for key,val in fields.items()).encode('cp1252',errors='replace')
        attachments=[(f'M{message_id}.cmf.eef.ezp',em.encode_file(em.struct.pack('<I',len(cmf))+cmf)),
                     (f'M{message_id}_easlst.dat.ezp',same_header.encode('ascii'))]
    attachments.append((f'M{message_id}.xml.ezp',decoder_xml(raw,same_header,p['origin'],p['sender'],p,message_id)))
    # Native EAS messages address geographic FIPS recipients; ordinary messages
    # use the explicit station address. This also matches Message Manager's To field.
    recipients=alert['same'] if activate else [recipient]
    return em.write_message(header,p['body'],recipients,strings,attachments)


def tls_context():
    """Use the portable Mozilla CA bundle; never disable peer/hostname checks."""
    try:
        import certifi
    except ImportError as exc:
        raise RuntimeError('Missing certifi: run python -m pip install --no-index --find-links=wheels -r requirements.txt') from exc
    return ssl.create_default_context(cafile=certifi.where())


def fetch(url,accept='application/xml'):
    """Retrieve one HTTPS document with certificate verification and size limit."""
    if urllib.parse.urlsplit(url).scheme!='https':raise ValueError('Feed URLs must use HTTPS')
    request=urllib.request.Request(url,headers={'User-Agent':'EMnetDirect (https://github.com/dondaplayer1/EMnetDirect)','Accept':accept,'Cache-Control':'no-cache'})
    with urllib.request.urlopen(request,context=tls_context(),timeout=25) as response:
        data=response.read(MAX_DOWNLOAD+1)
        if len(data)>MAX_DOWNLOAD:raise ValueError('Feed response too large')
        return data

def explicitly_expired(exc):
    """FEMA returns HTTP 403 with this message for expired CAP documents."""
    if not isinstance(exc,urllib.error.HTTPError) or exc.code!=403:return False
    try:
        raw=exc.read(8193)
        if len(raw)>8192 or b'<!DOCTYPE' in raw.upper():return False
        try:
            root=ET.fromstring(raw)
            message=next((x.text or '' for x in root.iter() if local(x.tag)=='message'),'')
        except ET.ParseError:
            message=json.loads(raw).get('message','')
        return bool(re.fullmatch(r'The message with id .+ has already expired\.',str(message).strip(),re.I))
    except Exception:return False


def documents(raw,url):
    """Expand standalone/inline CAP or Atom links into (CAP bytes, URL) pairs.

    Same-host feed links inherit the PIN and are upgraded from HTTP to HTTPS.
    Linked retrieval failures are counted so a later poll can retry them.
    """
    if b'<!DOCTYPE' in raw.upper():raise ValueError('DOCTYPE not accepted')
    root=ET.fromstring(raw)
    if local(root.tag)=='alert' or any(local(x.tag)=='alert' for x in root.iter()):
        # Feed inline alerts are authored from their XML subtree; standalone CAP stays byte-exact.
        if local(root.tag) in ('feed','entry'):
            return [(ET.tostring(x,encoding='utf-8',xml_declaration=True),url) for x in root.iter() if local(x.tag)=='alert']
        return [(raw,url)]
    links=[]
    for entry in root.iter():
        if local(entry.tag)!='entry':continue
        choices=[x for x in entry if local(x.tag)=='link' and x.get('href')]
        caplinks=[x for x in choices if 'cap' in x.get('type','').lower()]
        choices=caplinks or [x for x in choices if x.get('rel','alternate')=='alternate']
        if choices:links.append(urllib.parse.urljoin(url,choices[0].get('href')))
    out=FeedDocuments()
    for link in dict.fromkeys(links):
        parent=urllib.parse.urlsplit(url);child=urllib.parse.urlsplit(link)
        if parent.scheme=='https' and child.scheme=='http' and child.hostname==parent.hostname:
            link=urllib.parse.urlunsplit(child._replace(scheme='https'))
            child=urllib.parse.urlsplit(link)
        parent_params=urllib.parse.parse_qs(parent.query)
        if 'pin' in parent_params and child.hostname==parent.hostname:
            params=urllib.parse.parse_qs(child.query)
            if 'pin' not in params:
                link+=('&' if child.query else '?')+urllib.parse.urlencode({'pin':parent_params['pin'][0]})
        key=hashlib.sha256(link.encode()).hexdigest()
        if key in EXPIRED_DOCUMENTS:continue
        try:out.append((fetch(link),link))
        except Exception as exc:
            if explicitly_expired(exc):
                EXPIRED_DOCUMENTS[key]=None
                if len(EXPIRED_DOCUMENTS)>MAX_EXPIRED_DOCUMENTS:EXPIRED_DOCUMENTS.popitem(last=False)
                logging.info('Skipping expired CAP document: %s',redacted_url(link))
                continue
            out.failures+=1
            logging.warning('CAP retrieval failed from %s: %s',redacted_url(link),exc)
    return out

def redacted_url(url):
    parts=urllib.parse.urlsplit(url)
    params=urllib.parse.parse_qsl(parts.query,keep_blank_values=True)
    query=urllib.parse.urlencode([(key,'REDACTED' if key.lower() in ('pin','token','key','password') else val) for key,val in params])
    return urllib.parse.urlunsplit(parts._replace(query=query))

def matches_weather(alert,config):
    """Match configured SAME counties, rejecting alerts with only marine UGCs."""
    if alert.get('county_index_match') and alert['msgType']=='Cancel' and not alert['ugc'] and not alert['same']:
        return True
    land=[x for x in alert['ugc'] if x[:2] not in ('AM','AN','GM','LC','LE','LH','LM','LO','LS','PH','PK','PM','PS','PZ','SL')]
    if config.get('exclude_marine',True) and alert['ugc'] and not land:return False
    if config['same_counties']==['*']:return True
    wanted={x[-5:] for x in config['same_counties']}
    matches=bool(wanted & {x[-5:] for x in alert['same']})
    if matches:return True
    # Forecast-zone CAP may lack county SAME codes; the county API index already
    # resolves county-to-forecast-zone associations. Keep land zone matches.
    return bool(alert.get('county_index_match') and land)


def nws_documents(source,config,seen=None):
    """Retrieve active and recently changed county alerts, including pagination.

    County queries include associated forecast-zone alerts. Per-document failures
    do not discard successful documents. Marine-only alerts are filtered later.
    """
    counties=[]
    for code in config['same_counties']:
        if code=='*':continue
        state=fmt.NAMES['states'].get(code[1:3])
        if not state or state.get('marine'):raise ValueError('Unknown land county '+code)
        counties.append(state['abbreviation']+'C'+code[-3:])
    query=({'region_type':'land'} if config.get('exclude_marine',True) else {}) if config['same_counties']==['*'] else {'zone':','.join(counties)}
    base=source['url'].rstrip('/')
    if base.endswith('/active'):base=base[:-7]
    urls=[base+'/active?'+urllib.parse.urlencode(query),
          base+'?'+urllib.parse.urlencode(query|{'limit':500,'start':(dt.datetime.now(UTC)-dt.timedelta(minutes=20)).isoformat(timespec='seconds')})]
    ids=[];visited=set();out=FeedDocuments()
    for url in urls:
        while url and url not in visited:
            visited.add(url)
            try:index=json.loads(fetch(url,'application/geo+json'))
            except Exception:
                out.failures+=1;logging.exception('NWS index failed');break
            for feature in index.get('features',[]):
                ident=feature.get('id')
                if not ident:continue
                meta=feature.get('properties') or {}
                identifier=meta.get('id') or urllib.parse.unquote(ident.rsplit('/',1)[-1])
                if seen and meta.get('sender') and meta.get('sent') and seen(meta['sender'],identifier,meta['sent']):continue
                ids.append(ident)
            url=index.get('pagination',{}).get('next')
            if url and urllib.parse.urlsplit(url).hostname!='api.weather.gov':raise ValueError('Unexpected NWS pagination host')
    for ident in dict.fromkeys(ids):
        try:out.append((fetch(ident,'application/cap+xml'),ident))
        except Exception:
            out.failures+=1;logging.exception('NWS CAP retrieval failed')
    return out


def nws_context(alert,cache):
    """Find the exact NWS text product by AWIPS/WMO, never attach an unrelated one."""
    params=fmt.parameters(alert['info'])
    awips=fmt.first(params,'AWIPSidentifier');wmo=fmt.first(params,'WMOidentifier')
    if not re.fullmatch(r'[A-Z0-9]{6}',awips) or not wmo:return {}
    key=(awips,wmo,fmt.first(params,'VTEC'))
    if key in cache:return cache[key]
    product_url=f'https://api.weather.gov/products/types/{awips[:3]}/locations/{awips[3:]}'
    try:
        listing=json.loads(fetch(product_url,'application/ld+json'))
        for entry in listing.get('@graph',[])[:30]:
            ident=entry.get('@id') or entry.get('id')
            if not ident:continue
            if not ident.startswith('https://'):ident='https://api.weather.gov/products/'+ident
            product=json.loads(fetch(ident,'application/ld+json'));text=product.get('productText','')
            if wmo not in text:continue
            # Match the product's AWIPS identifier too; WMO headers are not unique alone.
            if not re.search(r'(?m)^'+re.escape(awips)+r'\s*$',text):continue
            lines=text.replace('\r\n','\n').replace('\r','\n').splitlines()
            first=next((i for i,line in enumerate(lines) if wmo in line),0)
            text='\n'.join(lines[first:]).strip()
            # Native NWSText records use doubled CRLF row separators.
            vtec=fmt.first(params,'VTEC')
            segments=re.split(r'(?m)^\$\$\s*$',text)
            selected=next((s for s in segments if vtec and vtec in s),text)
            result={'bulletin':text.replace('\n','\r\n\r\n'),'bulletin_body':selected}
            cache[key]=result;return result
    except Exception:logging.exception('NWS product retrieval failed for %s',awips)
    cache[key]={};return {}

def collect(config,spool):
    """Poll enabled sources once, writing new EEM/CAP/JSON files plus SQLite state.

    Apply configured statuses, expiry and NWS county filtering. Deduplicate by
    folder/sender/identifier/sent. Return per-source counts and errors. No send.
    """
    spool.mkdir(parents=True,exist_ok=True)
    db=sqlite3.connect(spool/'state.sqlite3')
    db.execute('CREATE TABLE IF NOT EXISTS alerts (key TEXT PRIMARY KEY, message_id INTEGER UNIQUE, folder TEXT, filename TEXT)')
    db.execute('CREATE TABLE IF NOT EXISTS sequence (id INTEGER)')
    if not db.execute('SELECT id FROM sequence').fetchone():db.execute('INSERT INTO sequence VALUES (?)',(int(time.time()),))
    results=[];product_cache={}
    for source in config['sources']:
        if not source.get('enabled',True):continue
        url=source['url']
        if source.get('pin'):
            parts=urllib.parse.urlsplit(url)
            query=urllib.parse.parse_qs(parts.query)
            query['pin']=[source['pin']]
            url=urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query,doseq=True)))
        try:
            if source['kind']=='nws':
                def seen(sender,identifier,sent):
                    key=hashlib.sha256((source['folder']+'\0'+sender+'\0'+identifier+'\0'+sent).encode()).hexdigest()
                    return db.execute('SELECT 1 FROM alerts WHERE key=?',(key,)).fetchone() is not None
                docs=nws_documents(source,config['nws'],seen=seen)
            else:docs=documents(fetch(url,source.get('accept','application/xml')),url)
            count=0;skipped_non_eas=0
            for raw,origin in docs:
                try:
                    alert=parse_cap(raw)
                    if source['kind']=='nws':alert['county_index_match']=True
                    if source['kind']=='nws' and not matches_weather(alert,config['nws']):continue
                    if source['folder']=='weather' and not matches_weather_event(alert,config['nws']):continue
                    if alert['status'] not in config.get('statuses',['Actual','Test','Exercise']):continue
                    expires=parse_time(alert['expires'])
                    if expires and expires<dt.datetime.now(UTC) and alert['msgType']!='Cancel':continue
                    folder=source['folder']
                    if folder=='weather':
                        reason=eas_skip_reason(alert,folder,config.get('native_eas',True),config.get('formatting'))
                        if reason:
                            skipped_non_eas+=1
                            logging.debug('Not forwarding %s: %s',alert['identifier'],reason)
                            continue
                    key=hashlib.sha256((folder+'\0'+'\0'.join(alert[x] for x in ('sender','identifier','sent'))).encode()).hexdigest()
                    if db.execute('SELECT 1 FROM alerts WHERE key=?',(key,)).fetchone():continue
                    ident=db.execute('SELECT id FROM sequence').fetchone()[0]+1
                    weather=nws_context(alert,product_cache) if source['kind']=='nws' and config['nws'].get('fetch_products',True) else {}
                    formatting=dict(config.get('formatting',{}))
                    if source['kind']=='nws':formatting['exclude_marine']=config['nws'].get('exclude_marine',True)
                    output=package(raw,folder,ident,config['receiver']['recipient'],config.get('native_eas',True),formatting,weather)
                    target=spool/f'I{ident}.eem'
                    target.write_bytes(output)
                    (spool/f'I{ident}.cap.xml').write_bytes(raw)
                    parsed=em.read_message(output);shown=fmt.presentation(parse_cap(raw)|weather,folder,config.get('formatting'))
                    (spool/f'I{ident}.preview.txt').write_text('From: '+shown['sender']+'\nAuthor: '+shown['author']+'\nSubject: '+shown['subject']+'\n\n'+(fmt.display_body(shown['body'],shown['start'],shown['end'],shown['timezone']) if parsed['header'][0x109] else shown['body']),encoding='utf-8',newline='')
                    (spool/f'I{ident}.json').write_text(json.dumps(dict(folder=folder,source=redacted_url(origin),
                      cap_identifier=alert['identifier'],status=alert['status'],msg_type=alert['msgType'],
                      subject=shown['subject'],native_eas=bool(parsed['header'][0x109]),
                      expires=shown['expires'].isoformat(),product_text=bool(shown['bulletin'])),indent=2))
                    db.execute('INSERT INTO alerts VALUES (?,?,?,?)',(key,ident,folder,target.name))
                    db.execute('UPDATE sequence SET id=?',(ident,));db.commit();count+=1
                except Exception:logging.exception('Could not process alert from %s',redacted_url(origin))
            failures=getattr(docs,'failures',0)
            results.append(dict(source=source['name'],new_messages=count,skipped_non_eas=skipped_non_eas,
              error=(f'{failures} source document/index retrieval(s) failed' if failures else None)))
        except Exception as exc:
            logging.exception('Feed collection failed: %s',source['name'])
            results.append(dict(source=source['name'],new_messages=0,error=str(exc)))
    db.close();return results

def delivery_target(config):
    receiver=config['receiver']
    interface=ipaddress.IPv4Address(receiver['feed_interface'])
    group=ipaddress.IPv4Address(receiver.get('group',em.GROUP))
    port=int(receiver.get('port',em.PORT))
    if interface.is_unspecified or interface.is_multicast or int(interface)==0xffffffff:
        raise ValueError('Listen IP must be an IPv4 address belonging to this VM')
    if not group.is_multicast:raise ValueError('Multicast group must be an IPv4 multicast address')
    if not 1<=port<=65535:raise ValueError('Multicast port must be 1..65535')
    return (str(group),port),str(interface)


def check_adapter(config):
    target,interface=delivery_target(config)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((interface,0))
        sock.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton(interface))
    return target,interface


def deliver(config,spool):
    """Submit native UDP packets locally; a .sent marker is not an acknowledgement."""
    target,interface=delivery_target(config)
    count=0
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((interface,0))
        sock.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton(interface))
        sock.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_TTL,1)
        sock.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_LOOP,1)
        for file in sorted(spool.glob('I*.eem')):
            marker=file.with_suffix('.sent')
            if marker.exists() or file.with_suffix('.expired').exists():continue
            raw=file.read_bytes();message=em.read_message(raw)
            expires=em.struct.unpack_from('<I',message['header'],0xd0)[0]
            if expires and expires<time.time():
                file.with_suffix('.expired').write_text('Expired before delivery; not transmitted.\n')
                continue
            sender=message['header'][9:42].split(b'\0',1)[0].decode('ascii',errors='replace')
            folder='weather' if sender.startswith('WX.') else 'inbox'
            metadata=file.with_suffix('.json')
            if metadata.exists():
                try:folder=json.loads(metadata.read_text(encoding='utf-8')).get('folder',folder)
                except (ValueError,OSError):pass
            if folder=='weather':
                code=message['strings'].get(0x10c,'')
                if not message['header'][0x109] or code=='NWS' or code not in fmt.NAMES['events']:
                    file.with_suffix('.skipped').write_text('Not transmitted: not an enabled EAS activation package.\n')
                    continue
            for packet in em.file_packets(raw,file.name):
                sock.sendto(packet,target);time.sleep(0.02)
            marker.write_text(dt.datetime.now(UTC).isoformat()+' UDP packets sent; receipt not confirmed.\n')
            if file.with_suffix('.skipped').exists():file.with_suffix('.skipped').unlink()
            count+=1
    return count
