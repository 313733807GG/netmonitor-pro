"""Discover verified node exits, then query each explicitly by address."""
import time,copy,json
import cleanip_credentials
from cleanip_mcp import Client as CleanIPClient
import ip_quality as q
from lookup_parsers import public_ip

def collect_quality(pipe,node,owner=None,family=None,cache=None,force=False,on_progress=None):
    cache=cache or {};prior=copy.deepcopy(cache.get('discovery') or {'ips':{},'errors':{}})
    saved={(x['source'],x['data']['ip']):copy.deepcopy(x['data']) for x in cache.get('records',[])
           if x.get('source') in ('ippure','cleanip','ipin') and x.get('data',{}).get('ip')}
    result={'node':node,'route_verified':True,'mode':str(family) if family else 'auto',
            'observed_ips':[],'observations':[],'time':time.strftime('%Y-%m-%d %H:%M:%S'),
            'errors':{},'discovery':{'ips':{},'errors':{}},'reused':[],'queried':[]}
    fresh={};pure_api_error=''
    records={'ippure':[],'cleanip':[]};failures={'ippure':[],'cleanip':[]}
    def check():
        if owner is not None and owner.isInterruptionRequested():raise q.ProbeCancelled('检测已取消')
        if not q.probe_mode_active(pipe):raise q.ProbeCancelled('检测已取消：代理模式已改变')
    def cached(site,ip):
        item=fresh.get((site,ip))
        if item and not item.get('details_error'):return item
        item=saved.get((site,ip))
        return item if not force and item and not item.get('details_error') else None
    def add(site,ip,data,reused=False):
        if public_ip(data['ip'])!=ip:raise ValueError('查询结果IP不符，未入库')
        records[site].append(data);result['observations'].append({'source':site,'data':data})
        if reused and (site,ip) not in fresh:result['reused'].append([site,ip])
        elif (site,ip) in fresh and [site,ip] not in result['queried']:result['queried'].append([site,ip])
    def finish():
        for site,values in records.items():
            if values:
                key=(lambda x:x['score'] if x.get('score') is not None else -1) if site=='ippure' else (lambda x:(100-x['score'],x.get('risk') if x.get('risk') is not None else -1))
                result[site]=max(values,key=key)
            if failures[site]:result['errors'][site]='；'.join(failures[site])[:500]
        pure=result.get('ippure') or {};clean=result.get('cleanip') or {}
        result['ip_mismatch']=bool(pure.get('ip') and clean.get('ip') and pure['ip']!=clean['ip'])
        return result
    wanted=(str(family),) if family else ('4','6');known=prior.get('ips') or {}
    if not force and all(v in known for v in wanted) and all(cached(s,known[v]) for v in wanted for s in (*records,'ipin')):
        result['discovery']=prior;result['observed_ips']=list(known.values())
        for v in wanted:
            for site in records:add(site,known[v],cached(site,known[v]),True)
            result['observations'].append({'source':'ipin','data':cached('ipin',known[v])})
        return finish()
    snapshot=pipe.proxies()
    if not isinstance(snapshot.get('proxies'),dict):
        result['errors']['request']='控制接口暂不可用：'+(getattr(pipe,'last_error','') or '未取得策略组列表')
        return result
    group=snapshot['proxies'].get(q.PROBE_GROUP,{})
    if group.get('type')!='Selector' or node not in group.get('all',[]) or not q.proxy_leaf(snapshot,node):raise ValueError('检测入口或目标节点不可用')
    api=None
    api_block=cache.get('cleanip_barrier','')
    pure_tried=False
    ipin_by_family={}
    def ipin_location(version):
        if version not in ipin_by_family:
            check()
            try:
                raw,_=q.proxy_get(pipe,'my.ipin.io','/info',q.PROBE_PORT,node,owner,
                                  family=6 if version=='6' else None,max_bytes=8192,timeout=4)
                obj=json.loads(raw)
                ip=public_ip(obj['ip'],int(version))
                loc={k:obj[k].strip()[:100] for k in ('country','region','city')
                     if isinstance(obj.get(k),str) and obj[k].strip() not in ('','-','—')}
                data={'ip':ip,'location':loc} if loc else None
            except (OSError,ValueError,KeyError,TypeError,AttributeError,q.http.client.HTTPException):
                data=None
            ipin_by_family[version]=data
            check()
        return ipin_by_family[version]
    def remember(item,site):
        ip=public_ip(item['ip'])
        fresh[(site,ip)]=item
        result['observations'].append({'source':site,'data':item})
        if ip not in result['observed_ips']:result['observed_ips'].append(ip)
        v=str(q.ipaddress.ip_address(ip).version)
        result['discovery']['ips'].setdefault(v,ip)
        result['discovery']['errors'].pop(v,None)

    def read_pure():
        nonlocal pure_tried,pure_api_error
        if pure_tried:return
        pure_tried=True
        try:
            raw,_=q.proxy_get(pipe,'my.ippure.com','/v1/info',q.PROBE_PORT,node,owner,timeout=4)
            item=q.parse_ippure(raw)
            item['query_method']='公开出口接口（实际出口已核实）'
            remember(item,'ippure')
        except Exception as exc:pure_api_error=str(exc)[:160]

    def discover(v):
        if not force and v in known:return public_ip(known[v],int(v))
        errors=[]
        for host in (f'ipv{v}.icanhazip.com', 'api.ipify.org' if v=='4' else 'api6.ipify.org'):
            check()
            try:
                raw,_=q.proxy_get(pipe,host,'/',q.PROBE_PORT,node,owner,max_bytes=128,timeout=4)
                return public_ip(raw.decode('ascii'),int(v))
            except Exception as exc:errors.append(host+'：'+str(exc)[:140])
        result['discovery']['errors'][v]='；'.join(errors)
        return None

    def read_clean(ip):
        nonlocal api,api_block
        item=cached('cleanip',ip)
        if item:
            add('cleanip',ip,item,True)
            return
        if api_block:
            result['cleanip_barrier']=api_block
            failures['cleanip'].append(ip+'：'+api_block)
            return
        try:
            if api is None:
                key=cleanip_credentials.load_key()
                api=CleanIPClient(pipe,node,key,owner) if key else False
            if not api:
                raise ValueError('未配置 CleanIP API 密钥；网页已改版，请运行 tools/configure_cleanip.py 自行配置')
            result['queried'].append(['cleanip',ip])
            data=api.query(ip)
            add('cleanip',ip,data)
            if data.get('details_error'):result['errors']['cleanip_details']=data['details_error']
        except Exception as exc:
            if api and any(x in str(exc) for x in ('401','403','429','额度','权限','拒绝')):
                api_block=str(exc)[:140]
                result['cleanip_barrier']=api_block
            failures['cleanip'].append(ip+'：'+str(exc)[:140])
            if ('cleanip',ip) in fresh:add('cleanip',ip,fresh[('cleanip',ip)])

    def publish():
        if on_progress:on_progress(copy.deepcopy(finish()))

    try:
        check()
        with q.selected_probe_node(pipe,node,result['errors']):
            # An observed address is valid only on the verified leaf, for its own family.
            if not known or force:read_pure()
            ordered=wanted
            if not family and '6' in result['discovery']['ips'] and '4' not in result['discovery']['ips']:
                ordered=('6','4')
            for v in ordered:
                check()
                ip=result['discovery']['ips'].get(v)
                if not ip:ip=discover(v)
                if not ip:
                    ipin=ipin_location(v)
                    if ipin:
                        ip=ipin['ip']
                        result['discovery']['ips'][v]=ip
                        result['discovery']['errors'].pop(v,None)
                        if ip not in result['observed_ips']:result['observed_ips'].append(ip)
                if ip:
                    result['discovery']['ips'][v]=ip
                    if ip not in result['observed_ips']:result['observed_ips'].append(ip)
                if not ip or not cached('ippure',ip):
                    read_pure()
                    ip=ip or result['discovery']['ips'].get(v)
                targets=[ip] if ip else []
                for source,actual in fresh:
                    if str(q.ipaddress.ip_address(actual).version)==v and actual not in targets:targets.append(actual)
                for target in targets:
                    check()
                    item=cached('ippure',target)
                    if item:add('ippure',target,item,True)
                    else:failures['ippure'].append(target+'：'+(pure_api_error or '轻量接口未取得此IP资料（已停用后台浏览器补查）'))
                    if item:publish()
                    read_clean(target)
                    check()
                    publish()
                    ipin=cached('ipin',target) or ipin_location(v)
                    if ipin and ipin['ip']==target:
                        result['observations'].append({'source':'ipin','data':ipin})
                        publish()
            if not any(v in result['discovery']['ips'] for v in wanted):
                result['errors']['request']='未取得'+('IPv'+str(family) if family else '节点')+'出口地址'
                result['address_missing']=True
                if pure_api_error:result.setdefault('fallback_errors',{})['ippure']=pure_api_error
            return finish()
    except q.ProbeCancelled:
        return dict(finish(),cancelled=True,partial=bool(result['observations']))
    except q.ProbeControlError as exc:
        result['errors']['request']=str(exc)
        return finish()
