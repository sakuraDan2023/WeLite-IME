"""Build the signed-source-derived, independently named Windows Installer product.
The MSI itself and the modified binaries are unsigned. No system changes here.
"""
import json
from pathlib import Path, PurePosixPath
import subprocess
import uuid
import xml.etree.ElementTree as ET

from desktop_payload import APP, DIST, STAGE, VERSION, verified, digest
from verify_side import require, verify
import settings_ui
import typing_features
import typing_menu
import desktop_settings as native

WIX = DIST/'setup-tools/wix/tools'
PRODUCT = '{CB5F4547-7798-549B-985B-A7A371CFE4E6}'
UPGRADE = '{CFECA773-C657-5DCA-89B9-9682329AE175}'
CLS = '{445C3C7A-FD1F-51DF-9935-55872FA0FBA0}'
TOOL = STAGE/'WeLiteProfile.exe'
MSI = DIST/'WeLite-3.0.3.11-x64.msi'
PIN = '1ba7076634a547e337056d5ef2206902004d6a577a5e6ba717de4ffa556a2255'
TOOL_PIN = '10b4f7acf74974c9e8929563176e7b907a92352a651f6f454a5dd955d5277782'
WIX_PIN = '15d50463c73dce31fbea5440ac33af47e92d54d4188166d207e9e39577b8fe0f'
child = ET.SubElement


def ident(prefix, key):
    return prefix + uuid.uuid5(uuid.UUID(UPGRADE), key).hex


def source():
    verify(STAGE/'Desktop.json', PIN)
    verify(TOOL, TOOL_PIN)
    meta = verified()
    view = STAGE/'Trimmed'/'app.so'
    view.parent.mkdir(exist_ok=True)
    view.write_bytes(settings_ui.trim((APP/settings_ui.MODULE).read_bytes()))
    verify(view, settings_ui.RESULT)
    host = view.with_name('welite_update.exe')
    host.write_bytes(native.customize((APP/native.HOST).read_bytes()))
    verify(host, native.OUTPUT)
    root = ET.Element('Wix', xmlns='http://schemas.microsoft.com/wix/2006/wi')
    product = child(root, 'Product', Id=PRODUCT, UpgradeCode=UPGRADE,
                    Name='WeLite 精简版', Manufacturer='WeLite Project',
                    Language='2052', Codepage='936', Version='3.0.318')
    child(product, 'Package', InstallerVersion='500', Compressed='yes', InstallScope='perMachine',
          Platform='x64', SummaryCodepage='936', Description='WeLite 3.0.3.11 x64')
    child(product, 'Media', Id='1', Cabinet='WeLite.cab', EmbedCab='yes', CompressionLevel='medium')
    child(product, 'Condition', Message='需要 64 位 Windows 10 或 11。').text = 'Installed OR (VersionNT64 AND WindowsBuild >= 9200)'
    child(product, 'Property', Id='ARPNOMODIFY', Value='1')
    child(product, 'Icon', Id='WeLiteProfile.exe', SourceFile=str(TOOL))
    child(product, 'Property', Id='ARPPRODUCTICON', Value='WeLiteProfile.exe')
    child(product, 'Property', Id='ARPCOMMENTS', Value='独立试验版，未签名。需要单独配对，卸载保留个人数据。')
    child(product, 'Property', Id='MSIRESTARTMANAGERCONTROL', Value='DisableShutdown')
    target = child(product, 'Directory', Id='TARGETDIR', Name='SourceDir')
    pf = child(target, 'Directory', Id='ProgramFiles64Folder')
    folder = child(pf, 'Directory', Id='WeLiteFolder', Name='WeLite')
    child(product, 'SetProperty', Id='WeLiteRootPath', Value='[ProgramFiles64Folder]WeLite',
          After='CostFinalize', Sequence='execute')
    menu = child(target, 'Directory', Id='ProgramMenuFolder')
    feature = child(product, 'Feature', Id='WeLite', Title='WeLite', Level='1', Absent='disallow')
    dirs = {'': folder}
    ids = {}

    def add_component(parent, key, bits=True):
        cid = ident('C', key)
        child(feature, 'ComponentRef', Id=cid)
        return child(parent, 'Component', Id=cid, Guid=str(uuid.uuid5(uuid.UUID(UPGRADE), key)),
                     Win64='yes' if bits else 'no')

    for name in sorted([*meta['files'], TOOL.name]):
        src = TOOL if name == TOOL.name else APP/name
        if name == settings_ui.MODULE:
            src = view
        elif name == native.HOST:
            src = host
        elif name in typing_features.RESULT:
            src = view.with_name(Path(name).name)
            src.write_bytes(typing_features.restore(name, (APP/name).read_bytes()))
            verify(src, typing_features.RESULT[name])
        if name in typing_menu.RESULT:
            data = typing_menu.customize(name, src.read_bytes())
            src = STAGE/'Menu'/name
            src.parent.mkdir(parents=True, exist_ok=True)
            src.write_bytes(data)
            verify(src, typing_menu.RESULT[name])
        parent = ''
        for part in PurePosixPath(name).parts[:-1]:
            full = (parent + '/' if parent else '') + part
            if full not in dirs:
                dirs[full] = child(dirs[parent], 'Directory', Id=ident('D', full), Name=part)
            parent = full
        cmp = add_component(dirs[parent], 'file/'+name)
        fid = ids[name] = ident('F', name)
        file = child(cmp, 'File', Id=fid, Source=str(src), Name=src.name, KeyPath='yes',
                     DiskId='1', Vital='yes', Checksum='yes' if src.suffix.lower() in ('.exe','.dll') else 'no')
        if name == VERSION+'/welite_update.exe':
            child(file, 'Shortcut', Id='WeLiteSettings', Directory=menu.get('Id'), Name='WeLite 精简版设置',
                  WorkingDirectory=dirs[VERSION].get('Id'), Arguments='-showsetting', Advertise='yes',
                  Icon='WeLiteProfile.exe', IconIndex='0')
        if name == TOOL.name:
            child(file, 'Shortcut', Id='WeLiteEnable', Directory=menu.get('Id'), Name='WeLite 启用输入法',
                  WorkingDirectory=folder.get('Id'), Arguments='--enable', Advertise='yes',
                  Icon='WeLiteProfile.exe', IconIndex='0')

    for bits, suffix in [(True, 'x64'),(False, 'x86')]:
        module_path = '[WeLiteRootPath]\\'+VERSION+'\\welite_tip_'+suffix+'.dll'
        cmp = add_component(folder if bits else target, 'registration/'+suffix, bits)
        cls = child(cmp, 'RegistryKey', Root='HKLM', Key='Software\\Classes\\CLSID\\'+CLS,
                    ForceDeleteOnUninstall='no')
        child(cls, 'RegistryValue', Type='string', Value='WeLite 精简版')
        server = child(cls, 'RegistryKey', Key='InprocServer32')
        child(server, 'RegistryValue', Type='string', Value=module_path, KeyPath='yes')
        child(server, 'RegistryValue', Type='string', Name='ThreadingModel', Value='Apartment')
        key = child(cmp, 'RegistryKey', Root='HKLM', Key='Software\\Tencent\\WeLite')
        for k,v in {'InstallDir':'[WeLiteRootPath]',
                    'InstallPath':'[WeLiteRootPath]\\'+VERSION,'Version':VERSION,
                    'DesktopPackage':'IndependentDesktopIME-v1'}.items():
            child(key, 'RegistryValue', Type='string', Name=k, Value=v)

    # Rollback actions are scheduled before their corresponding deferred actions.
    # Registry values and files are restored by Windows Installer itself.
    child(product, 'Binary', Id='WeLiteProfileTool', SourceFile=str(TOOL))
    sequence = child(product, 'InstallExecuteSequence')
    def action(name, arg, condition, when, phase='deferred', check=True):
        opts = dict(Id=name, BinaryKey='WeLiteProfileTool', ExeCommand=arg, Execute=phase,
                    Return='check' if check else 'ignore')
        if phase != 'immediate':
            opts['Impersonate']='no'
        child(product, 'CustomAction', **opts)
        child(sequence, 'Custom', Action=name, **when).text=condition
    add = 'NOT Installed AND NOT (ACTION="ADMIN")'
    remove = 'Installed AND REMOVE~="ALL"'
    action('VerifyAvailable','--preflight',add,dict(Before='InstallInitialize'),'immediate')
    action('UnlistCurrentUser','--disable',remove,dict(After='InstallValidate'),'immediate',False)
    action('UndoUnregister','--register',remove,dict(After='InstallInitialize'),'rollback',False)
    action('RemoveWeLiteProfile','--unregister',remove,dict(After='UndoUnregister'))
    action('UndoRegistration','--unregister',add,dict(After='WriteRegistryValues'),'rollback',False)
    action('RegisterWeLiteProfile','--register',add,dict(After='UndoRegistration'))
    action('ListForCurrentUser','--enable',add,dict(After='InstallFinalize'),'immediate',False)
    wxs = STAGE/'WeLite.wxs'
    ET.indent(root)
    ET.ElementTree(root).write(wxs, encoding='utf-8', xml_declaration=True)
    (STAGE/'files.json').write_text(json.dumps(ids, indent=2),encoding='utf-8')
    return wxs


def build():
    verify(DIST/'setup-tools/wix.nupkg', WIX_PIN)
    wxs=source()
    obj=STAGE/'WeLite.wixobj'
    subprocess.run([str(WIX/'candle.exe'), '-nologo','-arch','x64','-out',str(obj),str(wxs)],
                   cwd=STAGE,check=True)
    subprocess.run([str(WIX/'light.exe'), '-nologo','-spdb','-reusecab','-cc',str(STAGE/'cabcache'),
                    '-out',str(MSI),str(obj)],
                   cwd=STAGE,check=True)
    print(MSI.name, MSI.stat().st_size, digest(MSI))


if __name__ == '__main__':
    build()
