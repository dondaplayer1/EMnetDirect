"""CAP adapter for local EMnet receivers (Python 3.11+)."""
from __future__ import annotations
import argparse,copy,ipaddress,json,logging,logging.handlers,os,pathlib,re,sys,time,urllib.parse
import cap_bridge as engine

ROOT=pathlib.Path(__file__).resolve().parent
CONFIG=ROOT/'config.json'
DEFAULTS={
    'station_address':'','listen_ip':'','multicast_group':'224.7.7.7','multicast_port':7770,
    'author':'EMnet','timezone':'America/New_York','poll_seconds':30,'eas_audio':True,'bypass_eas_blockchannel':False,
    'fema':{'enabled':True,'url':'https://apps.fema.gov/IPAWSOPEN_EAS_SERVICE/rest/feed'},
    'nws':{'enabled':True,'url':'https://api.weather.gov/alerts',
           'counties':['011001'],'events':['RWT', 'DMO', 'RMT', 'TOR', 'TOA', 'SVR', 'SVA', 'FFW', 'FFA', 'FLW', 'WSW', 'BZW', 'HWW', 'SPS']},
    'custom_feeds':[]
}

def read_settings():
    if not CONFIG.exists():return copy.deepcopy(DEFAULTS)
    return json.loads(CONFIG.read_text(encoding='utf-8-sig'))

def runtime_config(settings):
    """Validate the single user config and expand fixed native formatting defaults."""
    address=settings['station_address'].strip().upper()
    if not re.fullmatch(r'[A-Z0-9]{2}\.[A-Z0-9]{3}',address) or address=='NA.001':
        raise ValueError('Enter this receiver\'s EMnet station address, such as MI.DNT (not NA.001).')
    engine.fmt.ZoneInfo(settings['timezone'])
    if not settings['author'].strip() or len(settings['author'].encode('ascii'))>16:
        raise ValueError('Author must be 1 to 16 ASCII characters.')
    poll=int(settings['poll_seconds'])
    if poll<30:raise ValueError('Polling interval must be at least 30 seconds.')
    bypass=settings.get('bypass_eas_blockchannel',False)
    if not isinstance(bypass,bool):raise ValueError('bypass_eas_blockchannel must be true or false.')
    events=settings['nws'].get('events',['*'])
    if not isinstance(events,list) or any(not isinstance(code,str) or (code!='*' and not re.fullmatch(r'[A-Z]{3}',code)) for code in events):
        raise ValueError('nws.events must be a list of three-letter NationalWeatherService codes, or ["*"].')
    if '*' in events and events!=['*']:raise ValueError('Use ["*"] alone to accept every NWS event.')
    sources=[]
    for name,key,kind,folder in [('FEMA IPAWS','fema','cap','inbox'),('NWS','nws','nws','weather')]:
        feed=settings[key]
        if not feed['enabled']:continue
        url=feed['url'].strip()
        parts=urllib.parse.urlsplit(url)
        if parts.scheme!='https' or not parts.hostname:raise ValueError(name+' needs a complete HTTPS URL.')
        source={'name':name,'kind':kind,'folder':folder,'url':url}
        if feed.get('pin','').strip():
            source['pin']=feed['pin'].strip()
        sources.append(source)
    counties=list(dict.fromkeys(settings['nws']['counties']))
    if settings['nws']['enabled']:
        if not counties:raise ValueError('Enter at least one county in nws.counties in config.json.')
        if '*' in counties and counties!=['*']:raise ValueError('Use ["*"] alone for all-US coverage.')
        for code in counties:
            if code=='*':continue
            if not re.fullmatch(r'0\d{5}',code) or code not in engine.fmt.NAMES['counties'] or not engine.fmt.is_land_same(code):
                raise ValueError('Unknown land county SAME code: '+str(code))
    for i,feed in enumerate(settings.get('custom_feeds',[]),1):
        if not feed.get('enabled',True):continue
        url=feed['url'].strip();parts=urllib.parse.urlsplit(url)
        if parts.scheme!='https' or not parts.hostname:raise ValueError('Custom feed needs a complete HTTPS URL.')
        folder=feed.get('folder','inbox')
        if folder not in ('inbox','weather'):raise ValueError('Custom feed folder must be inbox or weather.')
        source={'name':feed.get('name') or 'Custom '+str(i),'url':url,'kind':'cap','folder':folder}
        if feed.get('pin','').strip():source['pin']=feed['pin'].strip()
        sources.append(source)
    if not sources:raise ValueError('Enable at least one feed.')
    config={'receiver':{'recipient':address,'feed_interface':settings['listen_ip'].strip(),
                       'group':settings['multicast_group'].strip(),'port':int(settings['multicast_port'])},
            'sources':sources,'native_eas':bool(settings['eas_audio']),'statuses':['Actual','Test','Exercise'],
            'formatting':{'author':settings['author'],'timezone':settings['timezone'],'bypass_eas_blockchannel':bypass},
            'poll_seconds':poll,'nws':{'same_counties':counties,'events':events,'exclude_marine':True,'fetch_products':True}}
    engine.delivery_target(config)
    return config

class PrivateFormatter(logging.Formatter):
    def __init__(self,pins):
        super().__init__('%(asctime)s %(levelname)s %(message)s')
        self.pins=[pins] if isinstance(pins,str) else pins
    def format(self,record):
        text=super().format(record)
        for pin in self.pins:
            if pin:text=text.replace(pin,'[PIN]').replace(urllib.parse.quote_plus(pin),'[PIN]')
        return re.sub(r'(?i)([?&]pin=)[^\s&\"\'<>]+',r'\1[PIN]',text)

def configured_pins(settings):
    feeds=[settings.get('fema',{}),settings.get('nws',{})]+settings.get('custom_feeds',[])
    return [feed['pin'] for feed in feeds if feed.get('pin')]


def logging_setup(settings):
    folder=ROOT/'logs';folder.mkdir(exist_ok=True)
    formatter=PrivateFormatter(configured_pins(settings))
    handlers=[logging.StreamHandler(),logging.handlers.RotatingFileHandler(folder/'bridge.log',maxBytes=2_000_000,backupCount=3,encoding='utf-8')]
    for handler in handlers:handler.setFormatter(formatter)
    logging.basicConfig(level=logging.INFO,handlers=handlers,force=True)

def lock_instance():
    """Windows releases the lock automatically if the bridge exits or crashes."""
    import msvcrt
    handle=(ROOT/'bridge.lock').open('a+b');handle.seek(0);handle.write(b'0');handle.flush();handle.seek(0)
    try:msvcrt.locking(handle.fileno(),msvcrt.LK_NBLCK,1)
    except OSError:
        handle.close();raise RuntimeError('The bridge is already running. Stop the other copy first.')
    return handle

def main():
    parser=argparse.ArgumentParser(description='EMnet CAP adapter')
    parser.add_argument('--check',action='store_true',help='Check config and adapter binding without sending messages')
    args=parser.parse_args()
    try:
        settings=read_settings()
        config=runtime_config(settings)
        logging_setup(settings)
        engine.tls_context()
        target,interface=engine.check_adapter(config)
        if args.check:
            print('Configuration and adapter OK. No messages sent.')
            return 0
        with lock_instance():
            spool=ROOT/'spool';spool.mkdir(exist_ok=True)
            logging.info('CAP adapter started: %s to %s:%s; station %s',interface,*target,config['receiver']['recipient'])
            logging.info('Press Ctrl+C to stop.')
            while True:
                try:
                    for result in engine.collect(config,spool):
                        if result.get('error'):logging.warning('%s: %s',result['source'],result['error'])
                        else:logging.info('%s: %s new message(s), %s non-EAS skipped',result['source'],result['new_messages'],result.get('skipped_non_eas',0))
                    logging.info('Sent %s message(s)',engine.deliver(config,spool))
                except Exception:logging.exception('Polling failed; will retry')
                time.sleep(config['poll_seconds'])
    except KeyboardInterrupt:
        print('\nAdapter stopped.');return 0
    except Exception as exc:
        text=str(exc)
        for pin in configured_pins(locals().get('settings',{})):
            text=text.replace(pin,'[PIN]').replace(urllib.parse.quote_plus(pin),'[PIN]')
        print('Error:',text)
        print('Check config.json. Logs are in logs\\bridge.log.')
        return 1

if __name__=='__main__':raise SystemExit(main())
