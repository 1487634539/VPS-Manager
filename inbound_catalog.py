"""Read-only multi-panel catalog and user attachment audit for 3X-UI v3.12.0."""
import getpass
import hashlib
import json
import re
import time

import existing_inventory as inv

MAX_PANELS=8
FIELDS=('protocol','port','enabled','network','security')
REGION=re.compile(r'[A-Z]{2}(?:-[A-Z0-9]{1,8})?')
LABEL=re.compile(r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}')


class CatalogError(Exception):
    pass


def require(ok,message):
    if not ok:
        raise CatalogError(message)


def label_region(label,region):
    require(isinstance(label,str) and LABEL.fullmatch(label) is not None,'服务器标识格式无效。')
    require(isinstance(region,str) and REGION.fullmatch(region) is not None,'地区使用大写代码，如 JP、US-LA。')
    return label,region


def guid_hash(value):
    return hashlib.sha256(inv.identifier(value).encode()).hexdigest()


def flag(value):
    require(type(value) is bool,'API 布尔字段异常。')
    return value


def hint(value,allowed):
    if value is None or value=='':
        return 'unknown'
    require(isinstance(value,str),'协议提示字段异常。')
    return value if value in allowed else 'other'


def normalize(label,region,status,inbounds,nodes,clients):
    label_region(label,region)
    inv.version(status)
    guid=guid_hash(status.get('panelGuid'))
    direct={}
    transitive=0
    for row in inv.rows(nodes):
        if flag(row.get('transitive',False)):
            transitive+=1
            continue
        i=inv.integer(row.get('id'),1)
        require(i not in direct,'重复直接节点 ID。')
        remote=row.get('guid')
        direct[i]={'guid':guid_hash(remote) if remote else None,
                   'enabled':flag(row.get('enable')),
                   'mode':hint(row.get('inboundSyncMode'),('all','selected'))}
    records={}
    local_tags=set()
    for row in inv.rows(inbounds):
        i=inv.integer(row.get('id'),1)
        require(i not in records,'重复入站 ID。')
        node=row.get('nodeId')
        if node is not None:
            inv.integer(node)
        tag=inv.identifier(row.get('tag'))
        if node in (None,0):
            require(tag not in local_tags,'重复本地入站 tag。')
            local_tags.add(tag)
        records[i]={'id':i,'node':node or 0,'tag':tag,
                    'protocol':hint(row.get('protocol'),inv.PROTOCOLS|{'masque','tunnel'}),
                    'port':inv.integer(row.get('port'),1,65535),
                    'enabled':flag(row.get('enable')),
                    'network':hint(row.get('network'),('tcp','raw','udp','ws','grpc','httpupgrade','xhttp','kcp','quic','http','h2')),
                    'security':hint(row.get('security'),('none','tls','reality')),
                    'members':set()}
    users={}
    ids=set()
    unknown=0
    for row in inv.rows(clients):
        i=inv.integer(row.get('id'),1)
        email=inv.identifier(row.get('email'))
        require(i not in ids and email not in users,'重复客户端 ID 或标识。')
        ids.add(i)
        links=row.get('inboundIds')
        if links is None and 'inboundIds' in row:
            links=[]
        require(isinstance(links,list) and all(type(x) is int and x>0 for x in links)
                and len(links)==len(set(links)),'客户端关联列表异常。')
        users[email]={'enabled':flag(row.get('enable')),
                      'quota':inv.integer(row.get('totalGB')),
                      'expiry':inv.integer(row.get('expiryTime'),-2**63),
                      'links':sorted(links)}
        for ident in links:
            if ident in records:
                records[ident]['members'].add(email)
            else:
                unknown+=1
    return {'label':label,'region':region,'guid':guid,'records':records,'direct':direct,
            'transitive':transitive,'users':users,'unknown_links':unknown}


def capture(api,label,region):
    status=api.get('server/status')
    inv.version(status)
    result=normalize(label,region,status,api.get('inbounds/options'),
                     api.get('nodes/list'),api.get('clients/list'))
    end=api.get('server/status')
    inv.version(end)
    require(guid_hash(end.get('panelGuid'))==result['guid'],'读取期间面板实例变化。')
    # The API has no shared snapshot transaction. A second read of status
    # only detects instance/version drift, not all changes in membership.
    return result


def node_key(panel,row):
    return panel['guid']+':'+str(row['id'])


def validate_panels(panels):
    require(1<=len(panels)<=MAX_PANELS,'面板数量超出范围。')
    require(len({p['label'] for p in panels})==len(panels),'服务器标识重复。')
    require(len({p['guid'] for p in panels})==len(panels),'面板 GUID 重复，无法区分实例或克隆。')


def resolve(panel,row,by_guid):
    if not row['node']:
        return 'local',panel,row
    edge=panel['direct'].get(row['node'])
    if not edge or not edge['guid']:
        return 'unknown-node',None,None
    if edge['guid']==panel['guid']:
        return 'self-reference',None,None
    if sum(x['guid']==edge['guid'] for x in panel['direct'].values())!=1:
        return 'ambiguous-node',None,None
    origin=by_guid.get(edge['guid'])
    if origin is None:
        return 'origin-not-inspected',None,None
    prefix='n'+str(row['node'])+'-'
    tag=row['tag']
    candidates={tag,tag[len(prefix):] if tag.startswith(prefix) else prefix+tag}
    matches=[r for r in origin['records'].values() if not r['node'] and r['tag'] in candidates]
    if len(matches)!=1:
        return ('ambiguous-tag' if matches else 'tag-not-matched'),None,None
    return 'tag-candidate',origin,matches[0]


def public_row(panel,row):
    data={k:row[k] for k in FIELDS}
    data.update(key=node_key(panel,row),server=panel['label'],region=panel['region'],
                inbound_id=row['id'],associated_clients=len(row['members']))
    return data


def difference(a,b):
    # Unknown hints do not establish equality or a concrete mismatch.
    mismatches=[k for k in FIELDS if a[k]!=b[k] and 'unknown' not in (a[k],b[k])
                and 'other' not in (a[k],b[k])]
    unknown=[k for k in FIELDS if 'unknown' in (a[k],b[k]) or 'other' in (a[k],b[k])]
    return {'different_fields':mismatches,'unknown_fields':unknown,
            'only_projection_identifiers':len(a['members']-b['members']),
            'only_origin_identifiers':len(b['members']-a['members'])}


def catalog(panels):
    validate_panels(panels)
    by_guid={p['guid']:p for p in panels}
    local=[]
    projections=[]
    for panel in panels:
        for row in sorted(panel['records'].values(),key=lambda r:r['id']):
            data=public_row(panel,row)
            if not row['node']:
                local.append(data)
                continue
            status,origin,target=resolve(panel,row,by_guid)
            data.update(node_id=row['node'],mapping=status)
            if target is not None:
                data.update(candidate_origin_key=node_key(origin,target),
                            candidate_origin_server=origin['label'],
                            comparison=difference(row,target))
            # This is a projection, never another counted physical inbound.
            projections.append(data)
    groups={}
    for row in local:
        g=groups.setdefault(row['region'],{'observed_local_inbounds':0,'enabled_local_inbounds':0,'protocols':{}})
        g['observed_local_inbounds']+=1
        g['enabled_local_inbounds']+=row['enabled']
        proto=row['protocol']
        g['protocols'][proto]=g['protocols'].get(proto,0)+1
    return {'panels':[{'server':p['label'],'region':p['region'],
                       'local_inbounds':sum(not r['node'] for r in p['records'].values()),
                       'client_records':len(p['users']),'unknown_inbound_references':p['unknown_links'],
                       'transitive_nodes':p['transitive']} for p in panels],
            'observed_local_inbounds':len(local),'remote_projections':len(projections),
            'unresolved_projections':sum(x['mapping']!='tag-candidate' for x in projections),
            'by_region':groups,'local_catalog':local,'remote_projection_catalog':projections}


def audit(panels,identity,now_ms=None):
    validate_panels(panels)
    inv.identifier(identity)
    now_ms=int(time.time()*1000) if now_ms is None else now_ms
    output=[]
    for p in panels:
        user=p['users'].get(identity)
        if user is None:
            output.append({'server':p['label'],'region':p['region'],'record_found':False})
            continue
        expiry=user['expiry']
        expiry_state=('permanent' if expiry==0 else 'relative-or-unknown' if expiry<0 else
                      'expired' if expiry<=now_ms else 'future')
        links=[]
        for ident in user['links']:
            r=p['records'].get(ident)
            if r is None:
                links.append({'inbound_id':ident,'scope':'unresolved'})
            else:
                links.append({'key':node_key(p,r),'inbound_id':ident,
                              'scope':'remote-projection' if r['node'] else 'local',
                              'protocol':r['protocol'],'port':r['port'],'inbound_enabled':r['enabled']})
        output.append({'server':p['label'],'region':p['region'],'record_found':True,
                       'client_enabled':user['enabled'],'quota_bytes':user['quota'],
                       'expiry_state':expiry_state,'attachments':links})
    return {'records':output,'same_identifier_count':sum(x['record_found'] for x in output),
            'identity_verified':False,'effective_access_verified':False}


def collect():
    import server_registry
    registered=server_registry.collect_registered(capture)
    if registered is not None:
        return registered
    raw=input('面板数量（1～8）：').strip()
    require(re.fullmatch(r'[1-8]',raw) is not None,'面板数量无效。')
    panels=[]
    for i in range(int(raw)):
        label=input('服务器标识（如 JP-MAIN）：').strip()
        region=input('地区代码（如 JP、US-LA）：').strip().upper()
        label_region(label,region)
        require(all(p['label']!=label for p in panels),'服务器标识重复。')
        api=inv.input_panel('面板 '+str(i+1))
        if api is None:
            print('[取消] 不输出部分目录。')
            return None
        p=capture(api,label,region)
        require(all(q['guid']!=p['guid'] for q in panels),'面板 GUID 重复；停止。')
        panels.append(p)
    return panels


def inbound_catalog():
    print('【多面板统一入站目录】只读；统计直接读取的本地入站，远程投影单列。')
    panels=collect()
    if panels is None:
        return
    print(json.dumps(catalog(panels),ensure_ascii=False,indent=2))
    print('[说明] 地区由管理员标注，不验证地理位置；tag-candidate 仅表示候选映射。')
    print('未盘点的服务器不计入本地总数。轻量 API 不提供完整配置或实际代理认证。')


def user_access_audit():
    print('【指定用户关联审计】逐面板查找精确标识，不合并账号。')
    panels=collect()
    if panels is None:
        return
    identity=getpass.getpass('客户端标识（不回显，不保存）：')
    print(json.dumps(audit(panels,identity),ensure_ascii=False,indent=2))
    print('[说明] 同名不代表同一用户；入站关联不是实际认证、配额或订阅权限生效的证明。')
    print('不显示凭据、不累计跨面板流量、不修改关联。')
