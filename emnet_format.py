"""EMnet presentation profiles reconstructed from this receiver's stored messages.

These functions format text and factual labels; they do not perform network IO.
The receiver adds its own local-time event-duration footer after ingest.
"""
from __future__ import annotations
import datetime as dt
import json
import math
import pathlib
import re
from zoneinfo import ZoneInfo

NAMES=json.loads(pathlib.Path(__file__).with_name('emnet_names.json').read_text(encoding='utf-8'))
UTC=dt.timezone.utc
DEFAULTS={'author':'donut ;3','timezone':'America/New_York',
          'exclude_marine':True,
          'weather_sender':'WX.002','weather_station_id':'EMNETWX ',
          'inbox_sender':'CL.IPAWS','inbox_station_id':'CLIPAWS '}

def local(tag):return tag.rsplit('}',1)[-1]
def value(node,name,default=''):
    return next((x.text or '' for x in node if local(x.tag)==name),default)
def parse_time(text):return dt.datetime.fromisoformat(text.replace('Z','+00:00')).astimezone(UTC)
def parameters(info):
    out={}
    for p in info:
        if local(p.tag)=='parameter':out.setdefault(value(p,'valueName'),[]).append(value(p,'value'))
    return out
def first(params,key,default=''):return next(iter(params.get(key,[])),default)
def crlf(text):return text.replace('\r\n','\n').replace('\r','\n').replace('\n','\r\n')
MARINE_UGC={'AM','AN','GM','LC','LE','LH','LM','LO','LS','PH','PK','PM','PS','PZ','SL'}
def is_land_same(code):return not NAMES['states'].get(code[1:3],{}).get('marine',False)

def duration_minutes(start,end):
    """Use observed native rounding: quarters through one hour, halves above it."""
    minutes=max(1,(end-start).total_seconds()/60)
    step=15 if minutes<=60 else 30
    return min(99*60+30,max(15,math.ceil(minutes/step)*step))

def geography(codes):
    """Return ordered native state groups and county names from the unit's tables."""
    groups={}
    for code in codes:
        data=NAMES['counties'].get(code) or NAMES['counties'].get('0'+code[1:])
        if not data:continue
        state=NAMES['states'].get(code[1:3],{})
        if state.get('marine'):continue
        key=data['state'];group=groups.setdefault(key,{'state':state.get('name',key),'unit':state.get('unit','County'),'names':[]})
        name=re.sub(r' (County|Parish|Borough|Census Area)$','',data['name'])
        if name not in group['names']:group['names'].append(name)
    return groups

def location_text(groups,short=False):
    pieces=[]
    for abbr,g in groups.items():
        names=g['names'];state=g['state'];unit=g['unit']
        if len(names)==1:pieces.append(f'{names[0]} {unit} {state}')
        elif short:pieces.append(f"{abbr} Counties: "+','.join(names))
        else:
            listed=', '.join(names[:-1])+' and '+names[-1]
            pieces.append(f'the following {state} Counties:'+listed)
    return ''.join(pieces)

def weather_narrative(text):
    """Keep warning prose, excluding transport/product/geographic metadata."""
    text=text.replace('\r\n','\n').replace('\r','\n')
    lines=[];ugc_continuation=False
    product=r'(?:FFW|FFS|FLW|FLS|TOR|SVR|SVS|WSW|NPW|CFW|MWW|SMW|SPS|WCN|WOU|HLS|TCV|TCP|TSU|RFW|FFA|EWW)[A-Z0-9]{3}'
    for line in text.split('\n'):
        row=line.strip()
        if re.fullmatch(r'[A-Z]{4}\d{2}\s+[A-Z]{4}\s+\d{6}(?:\s+[A-Z]{3})?',row):continue
        if re.fullmatch(product,row):continue
        if row.startswith('/') and row.endswith('/') and re.search(r'\d{6}T\d{4}Z',row):continue
        tokens=[token for token in row.split('-') if token]
        has_ugc=any(re.fullmatch(r'[A-Z]{2}[CZ]\d{3}(?:>\d{3})?',token) for token in tokens)
        if row.endswith('-') and (has_ugc or ugc_continuation) and tokens and all(
            re.fullmatch(r'(?:[A-Z]{2}[CZ])?\d{3}(?:>\d{3})?|\d{6}',token) for token in tokens):
            ugc_continuation=not any(re.fullmatch(r'\d{6}',token) for token in tokens)
            continue
        if row:ugc_continuation=False
        lines.append(line)
    text='\n'.join(lines).strip()
    # Coordinates, motion vectors, forecaster IDs and trailing product sections
    # follow these delimiters and are not part of the spoken warning narrative.
    text=re.split(r'(?im)^\s*(?:&&|\$\$|LAT\.\.\.LON|TIME\.\.\.MOT\.\.\.LOC)(?=\s|$)',text)[0].rstrip()
    # Match the introduction regardless of action verb or intervening blank rows.
    intro=re.search(r'(?im)^[ \t]*The National Weather Service\b',text)
    if intro:
        # Preserve emergency/other meaningful headlines before the introduction.
        headlines=re.findall(r'(?ms)^[ \t]*\.\.\..*?\.\.\.[ \t]*(?=\n|$)',text[:intro.start()])
        text=('\n\n'.join(headlines)+'\n\n' if headlines else '')+text[intro.start():]
    else:
        headline=re.search(r'(?m)^[ \t]*\.\.\.',text)
        if headline:text=text[headline.start():]
        else:
            # Some updates start directly with observations rather than an NWS
            # introduction. Remove the standard office/date preamble only.
            issuance=re.search(r'(?im)^\s*\d{1,4}(?::\d{2})?\s*(?:AM|PM)\s+[A-Z]{2,5}\s+[A-Z]{3}\s+[A-Z]{3}\s+\d{1,2}\s+\d{4}\s*$',text)
            if issuance:text=text[issuance.end():]
    text=re.sub(r'\A(?:000\s*\n)+','',text)
    return text.strip()


def legacy_weather_text(text):
    """Apply the visible native bulletin conventions to new NWS CAP/product text.

    Existing EMnet descriptions bypass this conversion. Preserve line boundaries,
    turn bulletin bullets/ellipses into speech punctuation, and format HHMM times.
    """
    text=weather_narrative(text)
    if not text:return ''
    text=re.sub(r'(?m)^\*',' ',text)
    text=text.replace('...',',')
    text=re.sub(r'\b(\d{1,2})(\d{2})\s+(AM|PM)\b',lambda m:f'{int(m[1])}:{m[2]}{m[3]}',text)
    # Match the old body's single leading space on continuation rows.
    text=re.sub(r'(?m)^ {2,}',' ',text)
    return text.replace('\n','\r\r').rstrip(' ,')+'.' if not text.endswith('.') else text.replace('\n','\r\r')

def presentation(alert,folder,options=None):
    """Return subject/body/author/TTS/short text, identity and native weather fields."""
    opts=DEFAULTS|dict(options or {})
    if folder not in ('inbox','weather'):raise ValueError('Unknown folder')
    info=alert['info'];params=parameters(info)
    native=first(params,'OriginatingSystem')=='EMnet'
    start=parse_time(alert['effective'] or alert['sent'])
    expires=parse_time(alert['expires']) if alert['expires'] else start+dt.timedelta(hours=1)
    minutes=duration_minutes(start,expires);end=start+dt.timedelta(minutes=minutes)
    zone=ZoneInfo(opts['timezone']);begin_local=start.astimezone(zone);end_local=end.astimezone(zone)
    event_name=(NAMES['events'].get(alert['event_code'],{}).get('name') if alert['event_code']!='NWS' else None) or alert['event'].lower()
    groups=geography(alert['same'])
    body=alert['description'] or alert['headline'] or alert['event'] or 'CAP message'
    instruction=alert['instruction']
    if instruction and instruction.strip() not in body:body+='\r\n\r\n'+instruction
    subject=alert['headline'] or alert['event'] or 'CAP message'
    bulletin=first(params,'NWSText',alert.get('bulletin',''))
    ugc=first(params,'UGC')
    if not ugc and alert['ugc']:
        by_prefix={}
        for code in alert['ugc']:by_prefix.setdefault(code[:3],[]).append(code[3:])
        ugc=''.join(prefix+'-'.join(sorted(set(codes)))+'-' for prefix,codes in by_prefix.items())+expires.strftime('%d%H%M')+'-'
    vtec=first(params,'PVTEC',first(params,'VTEC'))
    hvtec=first(params,'HVTEC')
    station=opts[folder+'_station_id'];sender=opts[folder+'_sender']
    native_tts=first(params,'EASText',first(params,'TTSText'))
    short=first(params,'ShortText',first(params,'CMAMtext'))
    if folder=='weather':
        states='-'.join(groups) or 'US'
        subject=subject if native else f'EAS - {states} - {event_name.title()}'
        if not native:
            body=legacy_weather_text(alert.get('bulletin_body') or body)
            if not body:body=legacy_weather_text(alert['description'] or alert['headline'] or alert['event'])
        clock=end_local.strftime('%I:%M %p') if end_local.hour else end_local.strftime('00:%M %p')
        tomorrow='tomorrow at ' if end_local.date()==begin_local.date()+dt.timedelta(days=1) else ''
        prefix=f'The National Weather Service has issued A {event_name} for {location_text(groups)}, effective until {tomorrow}{clock}.'
        if native_tts and not native:native_tts=legacy_weather_text(native_tts)
        tts=native_tts or (prefix+' '+body)[:1800]
        short=short or f'{event_name} until {clock} for {location_text(groups,True)}..'
    else:
        body=body if native else crlf(body)
        tts=native_tts or body
        short=short or subject
    return dict(subject=subject,body=body,author=opts['author'],sender=sender,station=station,
                tts=tts,short=short,bulletin=bulletin,ugc=ugc,vtec=vtec,hvtec=hvtec,
                start=start,end=end,expires=expires,minutes=minutes,event_name=event_name,
                origin=('WXR' if folder=='weather' else first(params,'EAS-ORG','CIV')),
                language=alert['language'] or 'en-US',native=native,timezone=opts['timezone'],
                parameters=params,groups=groups,exclude_marine=opts['exclude_marine'])

def display_body(body,start,end,timezone='America/New_York'):
    """Predict this unit's receiver-added footer (including its fixed Windows label)."""
    zone=ZoneInfo(timezone);label='Eastern Standard Time' if timezone=='America/New_York' else timezone
    def stamp(t):
        t=t.astimezone(zone)
        return t.strftime('%a %m/')+str(t.day)+t.strftime('/%Y %I:%M%p')+' '+label
    return body+'\r\nEvent duration expressed in local time ('+label+'):\r\n    Starting: '+stamp(start)+'\r\n     Ending: '+stamp(end)+'\r\n'
