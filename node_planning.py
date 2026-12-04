"""3X-UI v3.12.0 node readiness, unsaved probes and lifecycle assessment.

POST test/inbounds are unsaved probes. Optional explicit registration is
handled by the separately guarded node_registration module.
"""
import http.client
import ipaddress
import json
import re
import socket

import existing_inventory as inv

PROBES=('nodes/test','nodes/inbounds')


class NodeError(Exception):
    pass


def require(ok,message):
    if not ok:
        raise NodeError(message)


def public_resolution(host,port):
    try:
        addresses={ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(
            host,port,type=socket.SOCK_STREAM)}
    except (OSError,ValueError):
        raise NodeError('从面板域名解析失败。') from None
    require(bool(addresses) and all(a.is_global and not a.is_multicast and not a.is_reserved
                                    for a in addresses),
            '从面板必须解析到公网地址；本版不放宽主面板的私网访问限制。')


def connection(worker,name,tags=()):
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,39}',name) is not None,
            '节点名称限 1～40 位字母、数字、下划线或连字符。')
    require(worker.dial_host==worker.host,'从面板必须可直接通过 HTTPS 域名访问；本机转发不代表主服务器可达。')
    require(isinstance(worker.token,str) and re.fullmatch(r'[A-Za-z0-9_.~-]{20,512}',worker.token),
            '从面板 Token 格式异常。')
    require(len(tags)==len(set(tags)) and all(valid_tag(t) for t in tags),'同步 tag 无效。')
    public_resolution(worker.host,worker.port)
    return {'name':name,'remark':'','scheme':'https','address':worker.host,
            'port':worker.port,'basePath':worker.path+'/' if worker.path else '/',
            'apiToken':worker.token,'clearApiToken':False,'enable':False,
            'allowPrivateAddress':False,'tlsVerifyMode':'verify','pinnedCertSha256':'',
            'inboundSyncMode':'selected','inboundTags':list(tags),'outboundTag':''}


def valid_tag(value):
    return isinstance(value,str) and re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}',value) is not None


def probe(master,action,worker,name):
    """Only these two fixed upstream endpoints; never accept arbitrary payloads."""
    require(action in PROBES,'禁止调用节点注册、更新、启用或删除接口。')
    body=connection(worker,name)
    conn=inv.DirectHTTPS(master.host,master.port,dial_host=master.dial_host,
                         timeout=25,context=master.context)
    try:
        conn.request('POST',master.path+'/panel/api/'+action,
                     body=json.dumps(body).encode(),
                     headers={'Authorization':'Bearer '+master.token,
                              'Content-Type':'application/json','Accept':'application/json'})
        response=conn.getresponse()
        require(response.status==200,'主面板探测接口返回 HTTP '+str(response.status)+'；不跟随跳转。')
        raw=response.read(inv.MAX_RESPONSE+1)
        require(len(raw)<=inv.MAX_RESPONSE,'探测响应过大。')
        value=json.loads(raw)
    except (OSError,http.client.HTTPException,ValueError,RecursionError):
        raise NodeError('主面板探测连接或响应解析失败；未显示原始响应。') from None
    finally:
        conn.close()
    require(isinstance(value,dict) and value.get('success') is True and 'obj' in value,
            '主面板探测未报告成功；未显示原始响应。')
    return value['obj']


def health_probe(value):
    require(isinstance(value,dict) and value.get('status')=='online',
            '主服务器探测未报告在线。')
    inv.version(value)
    latency=inv.integer(value.get('latencyMs'))
    return {'status':'online','latency_ms':latency,'version':inv.VERSION,
            'xray_state':value.get('xrayState') if value.get('xrayState') in ('running','stopped','error') else 'unknown'}


def options(rows,*,direct):
    result={}
    for row in inv.rows(rows):
        if direct:
            require(row.get('nodeId') in (None,0),'从面板含远程入站；暂不支持级联拓扑。')
        tag=row.get('tag')
        require(valid_tag(tag) and tag not in result,'入站 tag 非标准或重复。')
        protocol=row.get('protocol')
        require(protocol in inv.PROTOCOLS,'入站协议未识别。')
        port=inv.integer(row.get('port'),1,65535)
        result[tag]=(protocol,port)
    return result


def compare_options(direct,via_master):
    require(bool(direct),'从面板没有可规划的入站。')
    require(direct==via_master,'主服务器探测到的入站与直接查询不一致；停止规划。')
    return sorted(direct)


def selection(value,tags):
    require(bool(value.strip()),'必须明确选择同步范围。')
    parts=value.split(',')
    require(all(re.fullmatch(r'[0-9]{1,6}',v.strip()) for v in parts),'编号格式不合法。')
    ids=[int(v.strip()) for v in parts]
    require(len(ids)==len(set(ids)) and all(1<=i<=len(tags) for i in ids),'编号无效或重复。')
    return [tags[i-1] for i in sorted(ids)]


def readiness(master,worker):
    a=inv.snapshot(master)
    b=inv.snapshot(worker)
    result=inv.compare(a,b)
    require(result['assessment']=='candidate-only','两面板存在实例、拓扑、用户或入站冲突；先运行 compare-panels。')
    require(not a[0]['remote_inbounds'] and not b[0]['remote_inbounds'],
            '存在远端入站，暂不支持级联规划。')
    return a,b


def node_plan():
    print('【主从节点接入规划】不注册、不保存节点、不启用同步。')
    master=inv.input_panel('拟主面板')
    if master is None:
        return
    worker=inv.input_panel('拟从面板')
    if worker is None:
        return
    name=input('从节点名称（如 us-edge）：').strip()
    connection(worker,name)
    before=readiness(master,worker)
    print('主面板将临时收到从面板 Token，用于 HTTPS 连接探测及入站查询；本工具不保存。')
    if input('确认执行两项不保存的主服务器探测？[YES]：').strip()!='YES':
        print('[取消] 未发送探测。')
        return
    health=health_probe(probe(master,'nodes/test',worker,name))
    direct=options(worker.get('inbounds/options'),direct=True)
    tags=compare_options(direct,options(probe(master,'nodes/inbounds',worker,name),direct=False))
    for i,tag in enumerate(tags,1):
        protocol,port=direct[tag]
        print(str(i)+'. '+protocol+' / '+str(port)+' / tag='+tag)
    mode=input('同步范围 [1 指定入站/2 当前全部入站快照]（默认 1）：').strip() or '1'
    require(mode in ('1','2'),'无效同步模式。')
    chosen=tags if mode=='2' else selection(input('入站编号（英文逗号分隔）：'),tags)
    # "All" is deliberately converted to a fixed list; future inbound growth is never implicit.
    plan=connection(worker,name,chosen)
    after=readiness(master,worker)
    require(before[0][2]==after[0][2] and before[1][2]==after[1][2]
            and before[0][1]==after[0][1] and before[1][1]==after[1][1]
            and before[0][0]['inbounds']==after[0][0]['inbounds']
            and before[1][0]['inbounds']==after[1][0]['inbounds']
            and options(worker.get('inbounds/options'),direct=True)==direct,
            '规划期间面板实例、用户政策或入站已变化。')
    # Only display a projection. Never print API body, token, or private base path.
    print(json.dumps({'name':plan['name'],'scheme':'https','port':plan['port'],
                      'tlsVerifyMode':'verify','allowPrivateAddress':False,
                      'inboundSyncMode':'selected','inboundTags':chosen,
                      'probe':health,'registration':'not-executed'},
                     ensure_ascii=False,indent=2))
    print('[说明] 主面板探测不返回 GUID，入站一致也不能单独证明两条访问路径是同一实例。')
    mode=input('下一步 [1 仅完成规划/2 隔离测试机注册并立即同步]（默认 1）：').strip() or '1'
    require(mode in ('1','2'),'无效模式。')
    if mode=='2':
        from node_registration import register
        register(master,worker,name,chosen)
    else:
        print('[完成] 仅规划；未注册、未启用同步、未修改用户。')


def health_report(nodes,inbounds):
    ib=inv.rows(inbounds)
    ids=set()
    attached={}
    for row in ib:
        ident=inv.integer(row.get('id'),1)
        require(ident not in ids,'入站 ID 重复。')
        ids.add(ident)
        node=row.get('nodeId')
        if node is not None:
            inv.integer(node)
        if node not in (None,0):
            attached[node]=attached.get(node,0)+1
    result=[]
    seen=set()
    for row in inv.rows(nodes):
        i=inv.integer(row.get('id'))
        transitive=row.get('transitive',False)
        require(type(transitive) is bool and type(row.get('enable')) is bool,'节点状态结构异常。')
        if not transitive:
            require(i>0 and i not in seen,'直接节点 ID 无效或重复。')
            seen.add(i)
        count=attached.get(i,0) if not transitive else None
        status=row.get('status')
        mode=row.get('inboundSyncMode')
        secure=row.get('scheme')=='https' and row.get('tlsVerifyMode') in ('verify','pin','mtls')
        age=row.get('heartbeatAgeMillis')
        if age is not None:
            inv.integer(age)
        dirty=row.get('configDirty')
        require(type(dirty) is bool,'节点同步状态未知。')
        result.append({'id':i,'transitive':transitive,'enabled':row['enable'],
                       'status':status if status in ('online','offline','unknown') else 'unknown',
                       'heartbeat_age_ms':age,'latency_ms':inv.integer(row.get('latencyMs')),
                       'tls_verified_mode':secure,'sync_mode':mode if mode in ('all','selected') else 'unknown',
                       'config_dirty':dirty,'attached_inbounds':count,
                       'removal_assessment':('transitive-read-only' if transitive else
                          'blocked-attached' if count else
                          'manual-review-enabled' if row['enable'] else
                          'manual-review-no-attached-inbounds')})
    return {'nodes':result,'unresolved_node_references':sum(n for i,n in attached.items() if i not in seen)}


def node_status():
    api=inv.input_panel('主面板')
    if api is None:
        return
    inv.version(api.get('server/status'))
    report=health_report(api.get('nodes/list'),api.get('inbounds/options'))
    print(json.dumps(report,ensure_ascii=False,indent=2))
    print('[只读] 在线为缓存心跳，不是实时握手；暂停同步不等于关闭节点代理服务。')
    print('无关联入站也不等于可安全删除，仍需核对用户、流量基线与备份。')


def node_guide():
    print('【半自动节点管理】请先使用 node-plan 进行主服务器探测。')
    print('仅在隔离测试面板验证：节点 → 添加，HTTPS、真实证书域名、实际端口和私有路径、独立 Token。')
    print('TLS verify；禁止私网放行；同步模式 selected，明确选择 tag；不要启用自动全量同步。')
    print('上游 Create 使用 GORM default:true；即使提交 enable=false，也不能据源码保证禁用创建。')
    print('先验证空测试面板的注册、导入、同步和权限行为。暂停/删除须核对依赖与备份。')
    print('node-plan 支持明确确认后的独立测试机注册并立即同步；不支持生产注册、任意启停或删除。详见 docs/主从节点规划.md。')
