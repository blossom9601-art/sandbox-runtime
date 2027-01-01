import re,json,xml.etree.ElementTree as ET
def require(value,message):
    if not value:raise ValueError(message)
def read(p):return p.read_text(encoding='utf-8-sig')
def load_identities(path, products):
    """Validate the full batch once, before starting a build or creating outputs."""
    if path is None:
        return {product: None for product in products}
    def unique(items):
        out = {}
        for key, value in items:
            require(key not in out, 'duplicate Partner Center field')
            out[key] = value
        return out
    require(path.is_file() and path.stat().st_size <= 65536, 'invalid identity file')
    entries = json.loads(read(path), object_pairs_hook=unique)
    require(isinstance(entries, dict), 'invalid Partner Center profile')
    names = set()
    selected = {}
    for product in products:
        entry = entries.get(product)
        require(isinstance(entry, dict), 'missing product identity')
        name = fields(product, entry)[0].casefold()
        require(name not in names, 'products must have distinct package identities')
        names.add(name)
        selected[product] = entry
    return selected

def fields(product,identity=None,test_revision=0):
    require(product in ('Sandbox','Stackliner'), 'unsupported product')
    require(type(test_revision) is int and 0<=test_revision<=65535 and (identity is None or test_revision==0),'revision reserved for local tests')
    name='Sandbox Runtime' if product=='Sandbox' else product
    display=name+' Community Edition'
    version='1.0.1.0'
    application_id=name.replace(' ','')
    if identity is None:
        ident='SandboxWorkspace.'+application_id+'.Source.Test'
        publisher='CN=Sandbox Workspace Community Test, OID.2.25.311729368913984317654407730594956997722=1'
        org='Sandbox Workspace Community Test'
        display+=' (Source build)'
    else:
        for key in ('Name','Publisher','PublisherDisplayName'):
            value = identity.get(key)
            require(isinstance(value,str) and value == value.strip() and value.isprintable(), 'invalid Partner Center text')
        ident,publisher,org=[identity.get(x,'').strip() for x in ('Name','Publisher','PublisherDisplayName')]
        require(re.fullmatch('[A-Za-z0-9.-]{3,50}',ident) and not ident.lower().endswith('.test') and publisher.startswith('CN=') and len(publisher)>3 and 'oid.2.25.' not in publisher.casefold() and org and not any(c in ident+publisher+org for c in ('<','>','{','}','\n')), 'provide real Partner Center identity values')
        require(identity.get('Product')==product and identity.get('ConfirmedPartnerCenter') is True,'confirm each product and its identity')
        if 'DisplayName' in identity:
            display=identity['DisplayName']
            require(isinstance(display,str) and 1<=len(display)<=256 and display==display.strip()
                    and display.isprintable() and not display.lower().startswith('ms-resource:')
                    and not any(c in display for c in '<>{}'), 'invalid reserved product name')
        if 'Version' in identity: version=identity['Version']
    require(isinstance(version,str) and version.isascii() and len(version)<=19,'invalid package version')
    require(re.fullmatch(r'\d+\.\d+\.\d+\.0',version) and int(version.split('.')[0])>0 and all(0<=int(t)<=65535 for t in version.split('.')),'invalid Windows Store version')
    if test_revision: version=version.rsplit('.',1)[0]+'.'+str(test_revision)
    return ident,version,publisher,org,display,application_id

def xml(payload,product,identity=None,test_revision=0):
    ident,version,publisher,org,display,key = fields(product,identity,test_revision)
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
