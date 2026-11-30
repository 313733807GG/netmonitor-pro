"""Evidence-based hierarchy comparison and deterministic Chinese place names."""
import ipaddress
import re

ALIASES={
 'taiwan (province of china)':'台湾','taiwan, province of china':'台湾','hong kong sar china':'香港','pingtung':'屏东','pingtung city':'屏东市','taiwan':'台湾','taiwan province':'台湾','中国台湾':'台湾','台湾省':'台湾','臺灣':'台湾',
 'hong kong':'香港','hong kong sar':'香港','中国香港':'香港','hong kong island':'香港岛','kowloon':'九龙','new territories':'新界',
 'macao':'澳门','macau':'澳门','中国澳门':'澳门','china':'中国','united states':'美国','united states of america':'美国',
 'japan':'日本','singapore':'新加坡','south korea':'韩国','republic of korea':'韩国','canada':'加拿大','australia':'澳大利亚',
 'united kingdom':'英国','germany':'德国','france':'法国','netherlands':'荷兰','russia':'俄罗斯','india':'印度',
 'thailand':'泰国','vietnam':'越南','malaysia':'马来西亚','indonesia':'印度尼西亚','philippines':'菲律宾',
 'taipei':'台北市','taipei city':'台北市','台北':'台北市','臺北市':'台北市','new taipei':'新北市','new taipei city':'新北市',
 'taoyuan':'桃园市','taoyuan city':'桃园市','taichung':'台中市','taichung city':'台中市','tainan':'台南市','kaohsiung':'高雄市',
 'changhua':'彰化','changhua county':'彰化县','changhua city':'彰化市','彰化縣':'彰化县','yuanlin':'员林','yuanlin city':'员林市','員林市':'员林市',
 'hsinchu':'新竹','hsinchu city':'新竹市','hsinchu county':'新竹县','yilan':'宜兰','keelung':'基隆市',
 'tokyo':'东京','東京都':'东京','osaka':'大阪','kyoto':'京都','nagoya':'名古屋','fukuoka':'福冈','yokohama':'横滨','saitama':'埼玉',
 'shinjuku':'新宿','shinjuku city':'新宿','edogawa':'江户川','katsushika':'葛饰','chiyoda':'千代田','minato':'港区','shibuya':'涩谷',
 'seoul':'首尔','busan':'釜山','bangkok':'曼谷','kuala lumpur':'吉隆坡','jakarta':'雅加达','manila':'马尼拉',
 'california':'加利福尼亚州','washington':'华盛顿州','texas':'得克萨斯州','new york':'纽约','virginia':'弗吉尼亚州',
 'new jersey':'新泽西州','oregon':'俄勒冈州','illinois':'伊利诺伊州','florida':'佛罗里达州','georgia':'佐治亚州',
 'arizona':'亚利桑那州','nevada':'内华达州','massachusetts':'马萨诸塞州','colorado':'科罗拉多州','ohio':'俄亥俄州',
 'los angeles':'洛杉矶','la puente':'拉蓬特','west covina':'西科维纳','san jose':'圣何塞','san francisco':'旧金山','san diego':'圣迭戈','seattle':'西雅图',
 'new york city':'纽约','chicago':'芝加哥','dallas':'达拉斯','houston':'休斯敦','miami':'迈阿密','atlanta':'亚特兰大',
 'phoenix':'凤凰城','las vegas':'拉斯维加斯','boston':'波士顿','denver':'丹佛','portland':'波特兰','ashburn':'阿什本',
 'london':'伦敦','manchester':'曼彻斯特','paris':'巴黎','frankfurt':'法兰克福','berlin':'柏林','amsterdam':'阿姆斯特丹',
 'toronto':'多伦多','vancouver':'温哥华','montreal':'蒙特利尔','ontario':'安大略省','british columbia':'不列颠哥伦比亚省','quebec':'魁北克省',
 'sydney':'悉尼','melbourne':'墨尔本','brisbane':'布里斯班','new south wales':'新南威尔士州','victoria':'维多利亚州',
 'beijing':'北京市','shanghai':'上海市','guangdong':'广东省','shenzhen':'深圳市','guangzhou':'广州市','zhejiang':'浙江省','hangzhou':'杭州市',
}
SPECIAL={'台湾','香港','澳门'}

def zh(value,level=None):
    value=str(value or '').strip()
    contextual={'region':{'new york':'纽约州','changhua':'彰化县','pingtung':'屏东县'},'city':{'new york':'纽约市','washington':'华盛顿','changhua':'彰化市','yuanlin':'员林市'}}
    if value.casefold() in contextual.get(level,{}):return contextual[level][value.casefold()]
    return ALIASES.get(value.casefold(),ALIASES.get(value,value))

def path(location):
    values=[(location.get('country',''),'country')]
    if 'parts' in location:
        parts=location.get('parts') or []
        values += [(value,('region' if i==0 else 'city') if len(parts)>=2 else None) for i,value in enumerate(parts)]
    else:values += [(location.get(k,''),k) for k in ('region','city','district')]
    out=[]
    for value,level in values:
        value=zh(value,level)
        if value and value.casefold() not in [x.casefold() for x in out]:out.append(value)
    if len(out)>1 and out[0]=='中国' and out[1] in SPECIAL:out.pop(0)
    return out

def equivalent(a,b):
    a,b=a.casefold(),b.casefold()
    if a==b:return True
    # An unsuffixed abbreviation may match a full label, but city and county
    # labels with distinct explicit suffixes remain different.
    suffixes=('省','州','县','市','郡','区')
    return (a.endswith(suffixes) and not b.endswith(suffixes) and a[:-1]==b) or (b.endswith(suffixes) and not a.endswith(suffixes) and b[:-1]==a)

def subsequence(a,b):
    it=iter([x.casefold() for x in b])
    return all(any(equivalent(x,y) for y in it) for x in a)

def display(location):
    return path(location)

def levels(loc):
    result={k:zh(loc.get(k,''),k) for k in ('country','region','city','district')}
    if result['country']=='中国' and result['region'] in SPECIAL:result['country']=result['region'];result['region']=''
    if result['region']==result['country']:result['region']=''
    parts=loc.get('parts') or []
    if len(parts)>=2:result['region'],result['city']=zh(parts[0]),zh(parts[1])
    elif parts:
        value=zh(parts[0])
        if value.endswith(('县','省','州')):result['region']=value
        elif value.endswith('市') or value in ('东京','大阪','九龙','新界'):result['city']=value
    return result

def comparison(a,b):
    pa,pb=path(a),path(b)
    candidates=[pa,pb]+[path(x) for loc in (a,b) for x in loc.get('alternatives',[]) if isinstance(x,dict)]
    if any(subsequence(pa,c) and subsequence(pb,c) for c in candidates):return 'same'
    aa,bb=levels(a),levels(b)
    if any(aa[k] and bb[k] and not equivalent(aa[k],bb[k]) for k in aa):return 'different'
    # Unlabelled paths can omit intermediate levels. Only infer a deep
    # sibling conflict when the common parent and explicit level agree.
    shared=0
    for left,right in zip(pa,pb):
        if not equivalent(left,right):break
        shared+=1
    if shared>=2 and shared<min(len(pa),len(pb)):
        left,right=pa[shared],pb[shared]
        for suffix in ('省','州','县','市','郡','区','镇','乡','里','村','街道','路','街'):
            if left.endswith(suffix) and right.endswith(suffix):return 'different'
    return 'incomplete'

def city_scope(location):
    out={'country':location.get('country','')}
    if 'parts' in location:out['parts']=(location.get('parts') or [])[:2]
    else:
        for key in ('region','city'):out[key]=location.get(key,'')
    alternatives=location.get('alternatives') or []
    if alternatives:out['alternatives']=[city_scope(row) for row in alternatives if isinstance(row,dict)]
    return out


def clean_labels(row, clean):
    """Use this report's bilingual pairs only at their own geographic level."""
    row=dict(row)
    for key in ('country','region','city'):
        english=clean.get(key+'_en')
        local=clean.get(key)
        if english and local and str(row.get(key,'')).casefold()==english.casefold():
            row[key]=local
            if row.get('parts') and key!='country':
                index=0 if key=='region' else 1
                parts=list(row['parts'])
                if index<len(parts) and str(parts[index]).casefold()==english.casefold():
                    parts[index]=local
                    row['parts']=parts
    return row

# Small, reviewed containment table. County names are not globally unique.
# Sources: Orange County and LA County city directories, LA County Planning
# (Hacienda Heights), Changhua County township directory.
CALIFORNIA_COUNTIES={
    '洛杉矶县': {'洛杉矶','埃尔塞贡多','拉蓬特','西科维纳','哈仙达岗'},
    '橙县': {'尔湾','兰乔圣玛格丽塔'},
}
PLACE_NAMES={
    'irvine':'尔湾','rancho santa margarita':'兰乔圣玛格丽塔',
    'el segundo':'埃尔塞贡多','hacienda heights':'哈仙达岗',
    'orange county':'橙县','los angeles county':'洛杉矶县',
    'huatan':'花坛乡','huatan township':'花坛乡','花壇鄉':'花坛乡',
    'yuanlin city':'员林市','員林':'员林市','彰化縣':'彰化县',
}

def area_parts(loc):
    from PySide6.QtCore import QLocale
    lv=levels(loc)
    country=lv['country']
    code=loc.get('country_code') or loc.get('countryCode') or country
    if len(code)==2 and code.isascii() and code.isalpha():
        territory=QLocale.codeToTerritory(code.upper())
        if territory!=QLocale.AnyTerritory:
            country=zh(QLocale.territoryToString(territory),'country')
    region,city=lv['region'],lv['city']
    parts=loc.get('parts') or []
    if len(parts)==1 and not region and not city:city=zh(parts[0],'city')
    city=PLACE_NAMES.get(city.casefold(),city)
    county=loc.get('county','')
    inferred=''
    if country=='美国':
        district=loc.get('district','')
        if not county and (district.lower().endswith(' county') or district.endswith('县')):
            county=district
        county=PLACE_NAMES.get(county.casefold(),county)
        if region=='CA':region='加利福尼亚州'
        if not region and county=='洛杉矶县':region='加利福尼亚州'
        if region=='加利福尼亚州' and not county:
            county=next((name for name,places in CALIFORNIA_COUNTIES.items() if city in places),'')
            inferred=county
    if country=='台湾':
        county=county or region
        region='台湾'
        if not county and city in ('员林市','彰化市','花坛乡'):
            county=inferred='彰化县'
        if not county and city in ('台北市','新北市','桃园市','台中市','台南市','高雄市'):
            county,city=city,''
    elif country in SPECIAL:
        county,region=region or county,country
    return (country,region,county,city),inferred

def render_verified_locations(sources):
    """Compare only supplied rows on one IP. Keep unknown administrative levels empty."""
    clean=next((loc for source,loc in sources if source=='CleanIP'),{})
    entries=[]
    notes=[]
    for source,loc in sources:
        area,inferred=area_parts(clean_labels(loc,clean))
        if not any(area):continue
        entries.append((source,area))
        notes.append(source+'：'+' → '.join(dict.fromkeys(v for v in area if v))+
                     ('（行政隶属补全：'+inferred+'）' if inferred else ''))
    if not entries:return '地区未取得','没有当前 IP 的地址'
    # At each level keep rows compatible with the selected parents. A missing
    # field is not corroboration, and competing secondary rows do not vote.
    active=entries[:]
    chosen=[]
    # Include parent identity: a county with the same name in another state
    # is a different L3. Sources that only return a country have no L3 vote.
    counties=[(source.split('/')[0],area[:3]) for source,area in entries if all(area[:3])]
    conflict=any(s!=t and not all(equivalent(a,b) for a,b in zip(x,y))
                 for i,(s,x) in enumerate(counties) for t,y in counties[i+1:])
    shared_county=False
    for n in range(4):
        values=[(source,area[n]) for source,area in active if area[n]]
        if not values:
            chosen.append('')
            continue
        name,value=values[0]
        differs=any(not equivalent(value,v) for _,v in values[1:])
        confirms=len({source.split('/')[0] for source,_ in values})>=2 and not differs
        if n==2:
            qualified={s.split('/')[0] for s,area in active if all(area[:3])}
            shared_county=confirms and len(qualified)>=2 and not conflict
            conflict=conflict or (differs and len({s.split('/')[0] for s,_ in values})>1)
        if n==3 and shared_county and not confirms:break
        if differs and name!='CleanIP' and (n==3 or len({source.split('/')[0] for source,_ in values})==1):
            break
        chosen.append(value)
        if n==3 and confirms:notes.append('地址验证通过：已取得的城市层级一致。')
        if n>=2 and not confirms and clean and name!='CleanIP':notes.append('下级地名由 '+name+' 提供。')
        active=[(source,area) for source,area in active if not area[n] or equivalent(area[n],value)]
    if shared_county:notes.append('两项查询在第三级吻合。')
    if conflict:notes.append('同一 IP 的第三级行政区不同。')
    if len({source.split('/')[0] for source,_ in entries})==1:notes.append('单来源，未作跨服务印证。')
    source,area=entries[0]
    notes.append('来源：'+source+('（仅国家/地区）' if not any(area[1:]) else ''))
    parts=list(dict.fromkeys(v for v in chosen[1:] if v))
    if not parts:parts=[entries[0][1][0]] if entries[0][1][0] else []
    if any(re.search('[A-Za-z]',v) for v in parts):notes.append('未翻译地名保留原文。')
    return (' · '.join(parts) or '地区未取得')+('（分歧）' if conflict else ''),'\n'.join(notes)

def location_display(result):
    allowed=list(dict.fromkeys(result.get('observed_ips') or []))
    if not allowed:
        allowed=list(((result.get('discovery') or {}).get('ips') or {}).values())
    mode=result.get('mode')
    def eligible(item):
        ip=item.get('ip') or ''
        if allowed and ip not in allowed:return False
        if ip and mode in ('4','6'):
            try:
                if ipaddress.ip_address(ip).version!=int(mode):return False
            except ValueError:return False
        return True
    records=[]
    for row in list(result.get('node_evidence') or [])+list(result.get('observations') or []):
        if not isinstance(row,dict) or row.get('source') not in ('ippure','cleanip','ipin'):continue
        item=row.get('data') or {}
        if isinstance(item,dict) and eligible(item):records.append((row['source'],item))
    for source in ('ippure','cleanip','ipin'):
        item=result.get(source) or {}
        if isinstance(item,dict) and item and eligible(item):records.append((source,item))
    def preferred(source):
        top=result.get(source) or {}
        if isinstance(top,dict) and top and eligible(top) and path(top.get('location') or {}):return top
        items=[item for s,item in records if s==source and path(item.get('location') or {})]
        for ip in allowed:
            match=next((item for item in items if item.get('ip')==ip),None)
            if match:return match
        return items[0] if items else {}
    priority=('cleanip','ippure','ipin')
    reference=next((item for source in priority if (item:=preferred(source))),None)
    if not reference:return '地区未取得','当前出口未提供地理记录。'
    ip=reference.get('ip','')
    sources=[]
    for source,label in (('cleanip','CleanIP'),('ippure','IPPure'),('ipin','IPIN')):
        item=next((item for s,item in reversed(records)
                   if s==source and item.get('ip','')==ip and path(item.get('location') or {})),None)
        if not item:continue
        loc=item['location']
        rows=[row for row in loc.get('alternatives',[]) if isinstance(row,dict) and path(row)] if source=='ippure' else []
        if rows:
            if path(loc) and not any(path(row)==path(loc) for row in rows):rows.insert(0,loc)
            for row in rows:sources.append((label+'/'+str(row.get('source') or '接口'),row))
        else:sources.append((label,loc))
    text,tip=render_verified_locations(sources)
    if pure_record:=next((item for s,item in records if s=='ippure' and item.get('ip','')==ip),{}):
        if '公开出口接口' in pure_record.get('query_method',''):
            tip+='\nIPPure 仅采用接口记录，网页其他来源未取得。'
    if any(item.get('ip','')!=ip for _,item in records):tip+='\n两站 IP 不同，未跨 IP 拼接。'
    return text,tip
