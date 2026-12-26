import re,json,xml.etree.ElementTree as ET
def require(value,message):
    if not value:raise ValueError(message)
def read(p):return p.read_text(encoding='utf-8-sig')
def xml(payload,product,identity=None,test_revision=0):
    require(type(test_revision) is int and 0<=test_revision<=65535 and (identity is None or test_revision==0),'revision reserved for local tests')
    name='Sandbox Runtime' if product=='Sandbox' else product
    display=name+' Community Edition'
    version='1.0.0.0'
    key=name.replace(' ','')
    if identity is None:
        ident='SandboxWorkspace.'+key+'.Source.Test'
        publisher='CN=Sandbox Workspace Community Test, OID.2.25.311729368913984317654407730594956997722=1'
        org='Sandbox Workspace Community Test'
        display+=' (Source build)'
    else:
        ident,publisher,org=[identity.get(x,'').strip() for x in ('Name','Publisher','PublisherDisplayName')]
        require(re.fullmatch('[A-Za-z0-9.-]{3,50}',ident) and not ident.lower().endswith('.test') and publisher.startswith('CN=') and len(publisher)>3 and 'OID.2.25.' not in publisher and org and not any(c in ident+publisher+org for c in ('<','>','{','}','\n')), 'provide real Partner Center identity values')
        require(identity.get('Product')==product and identity.get('ConfirmedPartnerCenter') is True,'confirm each product and its identity')
        if 'Version' in identity: version=identity['Version']
    if (identity is None or 'Version' not in identity) and version.startswith('0.'):version='1.'+version.split('.',1)[1]
    require(re.fullmatch(r'\d+\.\d+\.\d+\.0',version) and int(version.split('.')[0])>0 and all(0<=int(t)<=65535 for t in version.split('.')),'invalid Windows Store version')
    if test_revision: version=version.rsplit('.',1)[0]+'.'+str(test_revision)
    x=ET.Element('Package',{'xmlns':'http://schemas.microsoft.com/appx/manifest/foundation/windows10','xmlns:uap':'http://schemas.microsoft.com/appx/manifest/uap/windows10','xmlns:rescap':'http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities','IgnorableNamespaces':'uap rescap'})
    ET.SubElement(x,'Identity',Name=ident,Publisher=publisher,Version=version,ProcessorArchitecture='x64')
    props=ET.SubElement(x,'Properties')
    for tag,txt in [('DisplayName',display),('PublisherDisplayName',org),('Logo','Assets\\StoreLogo.png')]: ET.SubElement(props,tag).text=txt
    ET.SubElement(ET.SubElement(x,'Dependencies'),'TargetDeviceFamily',Name='Windows.Desktop',MinVersion='10.0.22000.0',MaxVersionTested='10.0.26100.0')
    langs=ET.SubElement(x,'Resources')
    for lang in 'en-US ko-KR ja-JP zh-CN fr-FR de-DE es-ES'.split():ET.SubElement(langs,'Resource',Language=lang)
    a=ET.SubElement(ET.SubElement(x,'Applications'),'Application',Id=key,Executable='app\\'+product+'.Windows.exe',EntryPoint='Windows.FullTrustApplication')
    ET.SubElement(a,'uap:VisualElements',DisplayName=display,Description=display,Square150x150Logo='Assets\\Square150x150Logo.png',Square44x44Logo='Assets\\Square44x44Logo.png',BackgroundColor='transparent')
    ET.SubElement(ET.SubElement(x,'Capabilities'),'rescap:Capability',Name='runFullTrust')
    ET.indent(x);ET.ElementTree(x).write(payload/'AppxManifest.xml',encoding='utf-8',xml_declaration=True)
    return ident,version
