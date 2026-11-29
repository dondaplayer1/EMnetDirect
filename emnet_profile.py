"""Build and inspect independent local EMnet 4.1 account/reception profiles.

This does not register a station with a vendor server or supply vendor credentials.
Known layouts: 0x390-byte account record; 0x4b4-byte reception configuration.
"""
from __future__ import annotations
import argparse,datetime as dt,json,pathlib,re,struct
import emnet_protocol as wire

ACCOUNT_SIZE=0x390
RECEPTION_SIZE=0x4b4
FEATURES={'receive_messages':1,'emergency_menu':9}

def fixed(text,size,pad=False):
    raw=text.encode('ascii')
    if b'\0' in raw or len(raw)>=size:raise ValueError(f'Value must be shorter than {size} ASCII bytes')
    return raw.ljust(size-1,b' ')+b'\0' if pad else raw.ljust(size,b'\0')
def string(data):
    raw=data.encode('ascii')+b'\0'
    return struct.pack('<I',len(raw))+raw
def text(data):return data.split(b'\0',1)[0].decode('ascii',errors='replace').strip()
def validate(profile):
    if not 1<=int(profile['serial'])<0xffff00:raise ValueError('Invalid local serial')
    if not re.fullmatch(r'[A-Z0-9]{2}\.[A-Z0-9]{3}',profile['address']):raise ValueError('Address must look like MI.DNT')
    if profile['address']=='NA.001':raise ValueError('NA.001 is the uncommissioned placeholder')
    for code in profile['reception']['counties']:
        if not re.fullmatch(r'\d{6}',code):raise ValueError('County codes must have six digits')
    for code in profile['reception']['events']:
        if not re.fullmatch(r'[A-Z]{3}',code):raise ValueError('Event codes must have three letters')
    if not profile.get('offline_only',False):raise ValueError('This builder only supports offline local profiles')

def make_account(profile):
    validate(profile);record=bytearray(ACCOUNT_SIZE)
    put=lambda pos,val:struct.pack_into('<I',record,pos,val)
    put(0,int(profile['serial']));put(4,int(profile.get('revision',1)))
    bits=['0']*13
    for name,index in FEATURES.items():bits[index]='1' if profile.get('features',{}).get(name,False) else '0'
    record[8:41]=fixed(str(profile['serial'])+':'+''.join(bits),33)
    record[0x29:0x3a]=fixed('local-only',17)
    record[0x3c:0x5d]=fixed(profile['address'],33,pad=True)
    record[0x5d:0xa0]=fixed(profile.get('description','Independent offline station'),67)
    # Empty dynamic lists and pointer fields. The native loader initializes its
    # runtime pointers itself; no donor-account memory addresses are copied.
    return wire.encode_file(struct.pack('<H',1)+record+struct.pack('<HH',0,0))

def make_reception(profile):
    validate(profile);options=profile['reception'];record=bytearray(RECEPTION_SIZE)
    counties=list(dict.fromkeys(options['counties']));events=list(dict.fromkeys(options['events']))
    put=lambda pos,val:struct.pack_into('<I',record,pos,val)
    put(0,len(counties));put(8,len(events))
    # Native always-attended schedule: seven pairs of seconds after midnight.
    for day in range(7):put(0x28+day*8,0);put(0x2c+day*8,86400)
    put(0x78,int(profile['serial']))
    record[0x7c:0x9d]=fixed(profile['address'],33,pad=True)
    record[0x9d]=int(bool(options.get('enabled',False)))
    callsign=profile.get('callsign','LOCAL')
    record[0x6c:0x78]=fixed(callsign,12)
    # The trailing event flags control per-event processing, one byte per event.
    payload=bytes(record)+b''.join(string(x) for x in counties)+b''.join(string(x) for x in events)
    flags=int(options.get('event_policy',0x86)) if options.get('enabled',False) else 0x80
    if not 0<=flags<=255:raise ValueError('event_policy must be a byte')
    payload+=bytes([flags]*len(events))
    payload+=string(callsign)
    return wire.encode_file(payload)

def inspect_account(encoded):
    raw=wire.decode_file(encoded)
    if len(raw)<2+ACCOUNT_SIZE:raise ValueError('Account file too short')
    count=struct.unpack_from('<H',raw)[0]
    if count!=1:raise ValueError('Inspector currently supports single-account local profiles')
    record=raw[2:2+ACCOUNT_SIZE];token=text(record[8:41]);bits=token.split(':',1)[-1] if ':' in token else ''
    return {'count':count,'serial':struct.unpack_from('<I',record)[0],
            'revision':struct.unpack_from('<I',record,4)[0],
            'address':text(record[0x3c:0x5d]),'description':text(record[0x5d:0xa0]),
            'features':{name:len(bits)>index and bits[index]=='1' for name,index in FEATURES.items()},
            'decoded_bytes':len(raw)}

def inspect_reception(encoded):
    raw=wire.decode_file(encoded)
    if len(raw)<RECEPTION_SIZE:raise ValueError('Reception file too short')
    cursor=RECEPTION_SIZE
    def take():
        nonlocal cursor
        if cursor+4>len(raw):raise ValueError('Truncated string length')
        n=struct.unpack_from('<I',raw,cursor)[0];cursor+=4
        if not 1<=n<=4096 or cursor+n>len(raw):raise ValueError('Invalid string length')
        value=raw[cursor:cursor+n];cursor+=n
        if value[-1]!=0:raise ValueError('Unterminated string')
        return value[:-1].decode('ascii')
    counts=[struct.unpack_from('<I',raw,pos)[0] for pos in (0,8,0x14,0x1c)]
    if any(n>1000 for n in counts):raise ValueError('Unreasonable list count')
    counties=[take() for _ in range(counts[0])];events=[take() for _ in range(counts[1])]
    flags=list(raw[cursor:cursor+counts[1]]);cursor+=counts[1]
    cg_counties=[take() for _ in range(counts[2])];cg_events=[take() for _ in range(counts[3])]
    cursor+=counts[3]
    callsign=take()
    if cursor!=len(raw):raise ValueError('Unparsed reception bytes')
    return {'serial':struct.unpack_from('<I',raw,0x78)[0],'address':text(raw[0x7c:0x9d]),
            'enabled':bool(raw[0x9d]),'counties':counties,'events':events,'event_flags':flags,
            'character_generator_counties':cg_counties,'character_generator_events':cg_events,'callsign':callsign}

def build(profile,destination):
    destination.mkdir(parents=True,exist_ok=True)
    account=make_account(profile);reception=make_reception(profile)
    a=inspect_account(account);r=inspect_reception(reception)
    assert a['address']==r['address']==profile['address']
    assert a['serial']==r['serial']==profile['serial']
    (destination/'accounts.cfg').write_bytes(account)
    (destination/f"s{profile['serial']}_EAS.efg").write_bytes(reception)
    (destination/'profile-summary.json').write_text(json.dumps({'account':a,'reception':r,'offline_only':True},indent=2))
    return {'account':a,'reception':r}

def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='command',required=True)
    command=sub.add_parser('build');command.add_argument('profile',type=pathlib.Path);command.add_argument('--output',required=True,type=pathlib.Path)
    command=sub.add_parser('inspect');command.add_argument('file',type=pathlib.Path);command.add_argument('--kind',choices=['account','reception'],required=True)
    args=parser.parse_args()
    if args.command=='build':result=build(json.loads(args.profile.read_text()),args.output)
    else:result=(inspect_account if args.kind=='account' else inspect_reception)(args.file.read_bytes())
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
