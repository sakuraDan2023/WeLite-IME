"""Verify dictionary protocol evidence in the three original x64 PE files.
No process inspection, account data, network requests or library loading.
Run with the same Python environment as audit.py from the project directory.
"""
import csv
import hashlib
from pathlib import Path
import re
import struct
from audit import Image, Decoder, descriptor

SHA256 = '4a916dcbb0c89f2962f6692d92e9a78916802d8fe9888de21286140e6ffd28df'
OUTPUT = Path(__file__).with_name('Dictionary-Checks.csv')
HASHES = {
    'L': SHA256,
    'U': 'ca6a28ad11f1918f72e4eaf2e2b8224a3f55686a08bad6962c6206d31a51210a',
    'S': '50919f61ab54c4389095cf22370da11bc91da6dde477cb38970ff51ba291bf1a',
}


def desktop_checks(image, insn, literal, record):
    """Keep local commands, push events, group flags and request IDs separate."""
    is_ui = image.key == 'U'
    config, sync = (0x1034B20, 0x117A060) if is_ui else (0x571800, 0x57FF30)
    fd = descriptor(image.b, image.off(config))
    command = next(msg for msg in fd.message_type if msg.name == 'CommandV1')
    group = descriptor(image.b, image.off(sync))
    for ip, src, enum, expected in [
        (config, command, 'CommandType', {'NULL_UPDATE_GROUP': 401,
            'NULL_FETCH_GROUP_INFO_CONFIG': 402, 'NULL_SET_USER_DICT_SYNC': 403}),
        (sync, group, 'PushMsgEvent', {'SyncBindSuccess': 2, 'SyncUnBind': 6,
            'SyncGroupFuncSwitch': 9, 'SyncClipboardMsg': 4}),
        (sync, group, 'FuncSwitch', {'FuncSwitchUserDict': 4, 'FuncSwitchClipboard': 1,
            'FuncSwitchUserHotWords': 2, 'FuncSwitchVoiceRecap': 8}),
    ]:
        values = next(e.value for e in src.enum_type if e.name == enum)
        actual = {v.name: v.number for v in values}
        for name, value in expected.items():
            record(enum, ip, f'{name} = {actual[name]}', f'{name} = {value}')

    def pointer(ip):
        return struct.unpack_from('<Q', image.b, image.off(ip))[0] - image.ib

    if is_ui:
        for ip, key in [(0x8B3192, 'deviceSyncBind'), (0x8B3273, 'deviceSyncConfirmBind'),
                        (0x8B32BE, 'deviceSyncUnbind'), (0x8B3309, 'modifyDeviceSyncSettings'),
                        (0x8B3AA7, 'fetchGroupInfo'), (0x8B3B3D, 'setUserDictSync'),
                        (0x8C9009, 'type'), (0x8C911B, 'is_on'),
                        (0x8D17DF, 'is_on'), (0x8CF28B, 'user_dict')]:
            literal(ip, key)
        requests = [(0x8BB2EA, 'BindMatchCodeReq'), (0x8BA0B2, 'RealBindMatchCodeReq'),
                    (0x8BC50C, 'UnbindReq'), (0x8C9322, 'SetGroupFuncSwitchReq')]
    else:
        requests = [(0xDFEAA, 'GetGroupInfoReq'), (0xDA947, 'GetGroupInfoRsp')]
        for event, target in [(2, 0xDCC1D), (6, 0xDCC1D), (9, 0xDCC1D), (4, 0xDCC30)]:
            slot = 0xDD628 + 4*(event-2)
            record('dispatch event '+str(event), slot, hex(image.u(image.off(slot))), hex(target))
        for pos, fn in [(0x56AE30+16, 0xE5710), (0x56C988+16, 0x108840),
                        (0x591D08+0x128, 0x1AAAD0)]:
            record('callback slot', pos, hex(pointer(pos)), hex(fn))
        for ip, name in [(0x1AF285, 'network_login'), (0x1AF5C4, 'network_logout'),
                         (0x1AAB2F, 'group_sync_info_changed')]:
            thunk = insn(ip).near_branch_target
            start = image.off(thunk)
            jump = Decoder(64, image.b[start:start+6], ip=thunk).decode()
            record('engine import', thunk, image.imports[jump.ip_rel_memory_address],
                   'libwxhld.dll!wxime_'+name)
    for pos, expected in requests:
        vt = insn(pos).ip_rel_memory_address
        locator = pointer(vt-8)
        typename = image.u(image.off(locator)+12) + 16
        record('request RTTI', vt, image.cstr(typename),
               '.?AV'+expected+'@multiplatform@wetype@@')


def verify(image):
    if hashlib.sha256(image.b).hexdigest() != HASHES.get(image.key):
        raise ValueError(f'Unrecognized {image.key} module. No version fallback.')
    rows = []
    decoded = {}

    def record(kind, ip, value, expected):
        if value != expected:
            raise ValueError(f'{kind} {ip:X} expected {expected!r}, found {value!r}')
        rows.append((image.key, kind, f'0x{ip:X}', str(value)))

    def insn(ip):
        fn = image.scope(ip)
        if fn is None:
            # The leaf wrapper has no unwind record. Enter only at the verified call target.
            if image.key != 'L' or ip not in (0x2F2550, 0x2F2554):
                raise ValueError(f'No function for {ip:X}')
            fn = 0x2F2550
            start = image.off(fn)
            if fn not in decoded:
                decoded[fn] = {i.ip: i for i in Decoder(64, image.b[start:start+9], ip=fn)}
        elif fn not in decoded:
            decoded[fn] = {i.ip: i for i in image.decode(fn)}
        return decoded[fn][ip]

    def literal(ip, expected):
        i = insn(ip)
        if not i.is_ip_rel_memory_operand:
            raise ValueError(f'No RIP reference at {ip:X}')
        record('compiled string', ip, image.cstr(i.ip_rel_memory_address), expected)

    for row in INSTRUCTIONS[image.key].splitlines():
        if not row or row.startswith('#'):
            continue
        address, expected = row.split(' ', 1)
        ip = int(address, 16)
        actual = re.sub(r'0{5,}([0-9A-F]+)h', r'\1h', str(insn(ip)))
        record('instruction', ip, actual, expected)

    if image.key != 'L':
        desktop_checks(image, insn, literal, record)
        return list(dict.fromkeys(rows))

    # Each entry occupies 24 bytes. Addresses are preferred virtual addresses.
    for ip, name, number in [
        (0x12147F0, 'DropItem', 2),
        (0x1214808, 'DropSyllable', 1),
        (0x1214838, 'ModifyItem', 3),
        (0x1214AE0, 'FilterUserDictCleanUpInfo', 32),
        (0x1214AF8, 'FilterUserHotWords', 4),
        (0x1219518, 'CmdIdSyncGetGroupInfo', 34),
        (0x1219530, 'CmdIdUserDictCleanUpPush', 45),
        (0x1214850, 'UserDict', 0x80),
        (0x1214868, 'UserEnglishDict', 0x82),
        (0x1214880, 'UserFullEnglishDict', 0x8F),
        (0x1214898, 'UserSingleCnSelectDict', 0x9C),
        (0x12148B0, 'UserStrokesDict', 0x98),
        (0x12148C8, 'UserWubiDict', 0x99),
        (0x1214B60, 'FuncSwitchUserDict', 4),
        (0x1214BC0, 'BizUserDictSilentUpload', 9),
        (0x1214BD8, 'BizUserDictUpload', 5),
        (0x1219440, 'CmdIdAddDictIncrementalData', 41),
        (0x1219500, 'CmdIdSyncDictIncrementalData', 42),
        (0x1219560, 'CmdIdUserDictFullSyncInfoUpdate', 43),
        (0x1219548, 'CmdIdUserDictFullSyncInfoFetch', 44),
        (0x12194B8, 'CmdIdGetUserDictSilentUploadKey', 58),
        (0x12194A0, 'CmdIdCompleteUserDictSilentUpload', 59),
        (0x1219470, 'CmdIdApplyCosTokenV2', 60),
    ]:
        ptr, length, value = struct.unpack_from('<QQI', image.b, image.off(ip))
        start = image.off(ptr - image.ib)
        symbol = image.b[start:start+length].decode('ascii')
        record('enum', ip, f'{symbol} = {value}', f'{name} = {number}')

    for ip, expected in [(0x1F7650, 'wxime_create_session'),
                         (0x1FF500, 'wxime_network_login'),
                         (0x1FF780, 'wxime_network_logout'),
                         (0x201910, 'wxime_reset_user_dict'),
                         (0x1FCD00, 'wxime_group_sync_info_changed'),
                         (0x200660, 'wxime_register_get_config')]:
        record('export', ip, image.exp[ip], expected)

    for ip, vt, getter, name in [
        (0x27E906, 0x100B6C8, 0x88A756, 'GetGroupInfoReq'),
        (0x2939D8, 0x100B6C8, 0x88A756, 'GetGroupInfoReq'),
        (0x27EC75, 0x100C1B8, 0x893846, 'CleanUpUserDictReq'),
        (0x4C282F, 0x100BB98, 0x88E7D6, 'SyncUserDictIncrementalDataReq'),
        (0x4C3323, 0x100BAB8, 0x88DE46, 'AddUserDictIncrementalDataReq'),
        (0x896407, 0x100B968, 0x88CEC6, 'UserDictDeltaItem'),
        (0x4B4DC3, 0x100BD58, 0x890596, 'UpdateUserDictFullSyncInfoReq'),
        (0x4B36B2, 0x100BE38, 0x890E36, 'FetchUserDictFullSyncInfoReq'),
        (0x631F32, 0x100BFF8, 0x892886, 'ApplyCosTokenReqV2'),
        (0x2F052F, 0x100BFF8, 0x892886, 'ApplyCosTokenReqV2'),
        (0x2F01A0, 0x100C298, 0x893E96, 'CompleteUserDictSilentUploadReq'),
    ]:
        record('request type', ip, hex(insn(ip).ip_rel_memory_address), hex(vt))
        ptr, = struct.unpack_from('<Q', image.b, image.off(vt+8))
        record('type getter', vt+8, hex(ptr-image.ib), hex(image.scope(getter)))
        literal(getter, 'mmkb.' + name)
    ptr, = struct.unpack_from('<Q', image.b, image.off(0x100BFF8+11*8))
    record('serializer', 0x100BFF8+11*8, hex(ptr-image.ib), '0x892750')
    ptr, = struct.unpack_from('<Q', image.b, image.off(0xF0C118+0x10))
    record('group download callback', 0xF0C118+0x10, hex(ptr-image.ib), '0x4b5480')

    for ip, key in [(0x631B86, 'group_id'), (0x2F05EA, 'key_hash')]:
        value = insn(ip).immediate(1).to_bytes(8, 'little').decode('ascii')
        record('parameter', ip, value, key)

    for ip, expected in [
        (0x1FCD91, ', debug: '), (0x1FCDB0, ', func_switch:'),
        (0x4BF440, 'Need continue sync'),
        (0x4BF8EA, ' done, local_msg_id updated to '),
        (0x4BF96F, 'Recorder clean up done'),
        (0x4BFAA0, ' mismatch. inc_push_record:'),
        (0x723ADB, 'User dict inc merge, kind %d'),
        (0x706AB2, 'Invalid action type (DropItem) for user association dict'),
        (0x4C32EF, 'detail.items_size() == 0, skip'),
        (0x27DCFC, 'force clean up start, needPush: '),
        (0x27D302, 'HandlePullResp group id zero. Clear head'),
        (0x27E834, 'skip clean pull'),
        (0x27EA60, 'user_clean_up_pull'), (0x27ED23, 'user_dict_clean_push'),
        (0x293BB2, 'user_hot_word_pull'),
        (0x2F1187, 'user_dict_upload_switch'), (0x2F1310, '1'),
        (0x2F13B7, 'user_dict_upload_only_wifi'),
        (0x2F1565, 'user_dict_upload_max_size'),
        (0x2F1769, 'user_dict_upload_interval_minute'),
        (0x2F197E, 'user_dict_upload_dict_kinds'),
        (0x2F21CD, 'TryUpload return, switch off'),
        (0x2F2850, '/self/user_dict_silent_upload.bin'),
        (0x6304B6, '/self/user_dict_export.bin'), (0x6311BE, '/target/'),
        (0x4B2711, 'HardMergeToAllDicts result:'),
        (0x4A46CA, 'Full merge acknowledged, previous cursor:'),
        (0x4BDE6F, 'Inc merge total count:')]:
        literal(ip, expected)
    literal(0x4B40A4, 'Pull data from uin %llu')
    literal(0x4B43A1, 'Push self data')
    literal(0x62F1ED, 'ApplyCosTokenResp, err:')
    literal(0x6329FA, 'File was downloaded to ')

    init = b''.join(struct.pack('<I', insn(ip).immediate(1))
                    for ip in (0x2EECDF, 0x2EECE7))
    kinds = struct.unpack('<4H', init)
    record('initial dictionary IDs', 0x2EECDF, kinds, (128, 152, 153, 156))

    # Limited to direct rel32 calls/jumps in .text. Does not resolve every indirect caller.
    va, size, offset = image.ss[0]
    direct = {0x2F2550: [0x23693D], 0x2F2070: [0x2F2554], 0x2F0440: [0x2F2522],
              0x2F0130: [0x2EE528, 0x2EFCF5], 0x4C24E0: [0x282824, 0x4B7AD0],
              0x4C2C60: [0x282855]}
    found = {v: [] for v in direct}
    for hit in re.compile(rb'[\xe8\xe9]').finditer(image.b, offset, offset+size-4):
        ip = hit.start() - offset + va
        dst = ip + 5 + struct.unpack_from('<i', image.b, hit.end())[0]
        if dst in found and insn(ip).near_branch_target == dst:
            found[dst].append(ip)
    for dst, sources in direct.items():
        record('direct rel32 callers', dst, [hex(i) for i in found[dst]], [hex(i) for i in sources])
    return list(dict.fromkeys(rows))


INSTRUCTIONS = {
    'U': """\
8B3166 lea rax,[8BB1A0h]
8B3192 lea rdx,[1165BB0h]
8B3247 lea rax,[8BC0D0h]
8B3273 lea rdx,[1165C00h]
8B3292 lea rax,[8BC3B0h]
8B32BE lea rdx,[1165C18h]
8B32DD lea rax,[8C8FC0h]
8B3309 lea rdx,[1165C30h]
8B3A7B lea rax,[8BD5B0h]
8B3AA7 lea rdx,[1165E78h]
8B3B11 lea rax,[8D1670h]
8B3B3D lea rdx,[1165E98h]
8B3B55 movaps [rbp+0AA0h],xmm0
8BB2EA lea rax,[117BAB8h]
8BB5BD mov edx,12CEh
8BB5C2 mov r8d,1Fh
8BB5CB call ABE020h
8BC21B call 8BA060h
8BA0B2 lea rax,[117C038h]
8BA18E mov r8d,20h
8BA194 call ABE020h
8BC50C lea rax,[117BDD0h]
8BC5E4 mov r8d,23h
8BC5EA call ABE020h
8C9322 lea rax,[117BE80h]
8C9352 mov rax,[rsi+1C8h]
8C9363 movsxd rax,dword ptr [rdi]
8C9366 mov rdx,[rsi+1D0h]
8C936D test bl,bl
8C9371 or rax,rdx
8C9376 not eax
8C937A and rax,rdx
8C937D mov [rbp-18h],rax
8C93A6 call DE7F40h
8C9403 mov edx,12CEh
8C9408 mov r8d,27h
8C9411 call ABE020h
8CF27D shr al,2
8CF280 and al,1
8D1A96 mov dword ptr [rax+0B8h],193h
8D1AA6 mov [rax+0BCh],edi
8D1AD3 call AE6EF0h
8BD5F2 mov dword ptr [rax+0B8h],192h
8BD679 call AE6EF0h
""",
    'S': """\
1A6091 call 1AEFB0h
1AA0EF call 1AF470h
1AA119 call 1AEFB0h
1AF285 call 36BD0Ah
1AF5C4 call 36BD10h
DB3F2 cmp eax,191h
DB402 call DFE70h
DB40C cmp eax,192h
DB455 call DF0E0h
DB5A9 cmp eax,193h
DB5D9 cmp dword ptr [rsi+160h],1
DB5E0 sete cl
DB5EA mov [rax+0D0h],cl
DB5F7 mov [rax+0C8h],cl
DCAEF mov ebx,edx
DCBFC lea eax,[rbx-2]
DCBFF cmp eax,7
DCC11 mov edx,[rcx+rax*4+0DD628h]
DCC1B jmp rdx
DCC1D xor edx,edx
DCC26 call DFE70h
DFEAA lea rax,[5814B8h]
DFF82 lea r8,[56AE30h]
DFFEA mov edx,12CEh
DFFEF mov r8d,22h
DFFF8 call 160920h
E572B call DA900h
DA947 lea rax,[581BF0h]
DAB0C call E3470h
E34A9 mov rax,[rdx+48h]
E34AD mov [rbp-28h],rax
E34CB mov rax,[rdx+40h]
E34CF mov [rbp-30h],rax
E34D5 movzx eax,byte ptr [rdi+0D0h]
E34DC mov [rbp-10h],al
E3562 cmp [rdi+0A8h],rax
E356F cmp [rdi+0B0h],rax
E357C cmp [rdi+0B8h],rax
E3589 cmp [rdi+0C0h],rax
E3596 cmp [rdi+0C8h],al
E359E mov rcx,[rdi+30h]
E35A2 add rcx,48h
E35AA call DD650h
DD6DD call qword ptr [rax+10h]
108616 lea rcx,[rax+48h]
10861A lea rax,[56C988h]
108642 call F0B20h
10887F jmp qword ptr [rax+128h]
1A69FF lea rax,[591D08h]
1A6A06 mov [rbx],rax
1AAAE3 movzx eax,byte ptr [rdx+28h]
1AAAE7 mov [rsp+21h],al
1AAAEB mov rax,[rdx+8]
1AAAF4 mov rax,[rdx+10h]
1AAB2F call 36BD3Ah
""",
    'L': """\
# Group switch, write acknowledgements, incremental receive, reset and retry
1FCDA2 movzx edx,byte ptr [rbx+1]
1FCDC1 mov rdx,[rbx+10h]
1F458B call 27F5E0h
1F45E1 call 294B80h
1F45F6 mov rcx,[r14+360h]
27F701 lea rcx,[280F90h]
28100D call 27C430h
27C486 call 27C070h
27C117 call 27F870h
4C31AF call 8963C0h
4C31D7 movzx eax,byte ptr [r15]
4C31DB mov [rdi+2Ch],eax
4C3250 movzx eax,word ptr [r15+50h]
4C3259 mov [rdi+38h],eax
4C32AF cmp dword ptr [rbp-40h],0
4C32B3 jne short 4C3318h
4C35EC movups [r14+178h],xmm0
4C35FE mov byte ptr [r14+188h],1
4BF6B5 cmp byte ptr [rdi+188h],0
4BF6C8 cmp [r15+28h],eax
4BF6CC jne near ptr 4BFA43h
4BF6DB cmp dword ptr [r15+2Ch],0
4BF6E0 jne near ptr 4BF98Ah
4BF6E6 cmp dword ptr [r15+20h],0
4BF6EB jne near ptr 4BF98Ah
4BF929 mov rcx,[rdx+58h]
4BF92D mov rdx,[rdx+180h]
4BF934 call 73E5F0h
4BDC79 movzx eax,byte ptr [r14+2Ch]
4BDC7E mov [rbp+0D0h],al
4BDC84 movzx eax,word ptr [r14+38h]
4BDCF7 movzx eax,word ptr [r14+38h]
4BDD13 call 4B7550h
4BDD31 mov [r14],al
4BDECC mov r12d,80h
4BE031 call 723A70h
723BC8 call 721BD0h
721C16 call 7213C0h
7213DB lea rax,[7216A0h]
7217F0 cmp byte ptr [rbx],3
72182A call 726E10h
706916 movzx ecx,byte ptr [rsi]
70692D je near ptr 706A7Eh
4BF3F8 cmp byte ptr [rdi+44h],0
4BF3FC je near ptr 4BF596h
4BF54A lea rcx,[4C3F40h]
4BF586 call 25DC10h
4C3FA6 call 4B7C80h
4B7CC4 call 4B7A20h
4B7AC3 mov r8b,1
4B7AD0 call 4C24E0h
201A83 mov dl,1
201A85 call 27DDE0h
27DEC7 lea rcx,[280C40h]
280CA6 call 27C130h
27C174 call 27BE20h
27BE83 call 27DCA0h
27DCB0 movzx edi,dl
27DD2E test dil,dil
27DD31 je short 27DD56h
27DD51 call 27F7B0h
27DD63 call 2C5880h
27DDD7 jmp near ptr 27EE70h
27EFA4 test byte ptr [rsi+0B8h],4
27F1A6 call 27EBE0h
27ED44 mov dword ptr [rsp+38h],2Dh
27ED7C call 822D90h
4B4D31 call 4B4980h
4B4D38 jne short 4B4D67h
4B4D62 call 27F410h
27F531 lea rcx,[280EB0h]
280F2D call 27C380h
27C3D6 call 27BF80h
27C021 call 27F870h
27C02A call 27EE70h
27C057 call 27E650h
27E7F6 test byte ptr [r14+0B8h],4
27E971 mov qword ptr [rbp-80h],20h
27EA81 mov dword ptr [rsp+58h],22h
27EABC call 822D90h
27D2B7 cmp qword ptr [rax+48h],0
27D2BC jne near ptr 27D350h
27D346 call 27F7B0h
27D34B jmp near ptr 27D752h
27D656 cmp byte ptr [rbp+410h],0
27D65D jne short 27D66Ah
27D65F xor edx,edx
27D665 call 27DCA0h
2938D8 test byte ptr [r14+10h],2
293A16 mov qword ptr [rbp+0C0h],4
293BD3 mov dword ptr [rsp+58h],22h
293C10 call 822D90h
2EE528 call 2F0130h
# Session and group information can both schedule group sync
1FCE1F call 1F44D0h
1F7A68 call 1F44D0h
1F4637 call 282C10h
282D64 lea rcx,[283150h]
2831CD call 281840h
281896 call 2817C0h
28181E call 2824E0h
28281C xor r8d,r8d
282824 call 4C24E0h
282855 call 4C2C60h
282889 call 4B4BB0h
4B4BD1 test byte ptr [rdx+10h],4
4B4BD5 je near ptr 4B4D67h
4B4BDB mov r14,[rdx+8]
4B4BDF test r14,r14
4B4BE2 je near ptr 4B4D67h
4C25DA test r8b,r8b
4C25DD jne short 4C25F3h
4C25DF test byte ptr [rdx+10h],4
4C25E3 je near ptr 4C2C0Eh
4C25E9 cmp [rdx+8],r14
4C25ED je near ptr 4C2C0Eh
4C2C94 test byte ptr [rdx+10h],4
4C2C98 je near ptr 4C2F87h
4C2C9E cmp [rdx+8],r12
4C2CA2 je near ptr 4C2F87h
4C359C mov dword ptr [rsp+68h],29h
4C35D6 call 822D90h
4C2A50 mov dword ptr [rsp+58h],2Ah
4C2A87 call 822D90h
4BF3F3 call 4B70B0h
4B4FCD mov dword ptr [rsp+38h],2Bh
4B5004 call 822D90h
4B378E mov dword ptr [rsp+58h],2Ch
4B37C6 call 822D90h
# Group jobs share a queue with a direction byte at +0x70
4B42C3 lea rcx,[r14+68h]
4B4311 call 630CE0h
630DA1 mov byte ptr [rbp],1
630DA5 lea rdx,[rbp-70h]
630DAC call 633000h
4B45D3 lea rcx,[rsi+68h]
4B45D7 call 633100h
63310A xor eax,eax
633148 mov [rsp+0B8h],al
63314F lea rdx,[rsp+48h]
633158 call 633000h
633027 movsx rax,byte ptr [rdx+70h]
6330B7 call 62CE30h
62CEFE lea rax,[633870h]
63391F call 62D770h
62D7A5 call 62D340h
62D3C4 call 62F340h
62F51A lea r8,[6319F0h]
62F528 call r8
62F289 lea rax,[6322E0h]
62F297 call rax
# Download notification registration and dispatch
4A5E6F lea rcx,[rdi+68h]
4A5E73 call 62E430h
62E465 mov r14,rcx
62E523 mov rdx,r14
62E526 call 62DEE0h
62DF65 mov [rcx+68h],rdx
4A62AD lea rcx,[rdi+0F8h]
4A62B4 lea rax,[0F0C118h]
4A62BB mov [rbp+30h],rax
4A62D2 lea r8,[rbp+30h]
4A62DB call 4B5960h
63292B movzx eax,byte ptr [rsi+70h]
632931 jne near ptr 6329C1h
6329C1 cmp al,1
6329C3 jne near ptr 632CE9h
632A4F mov rbx,[rdi+68h]
632AAB lea rcx,[rbx+90h]
632AB2 call 62F800h
62F9C1 call qword ptr [rax+10h]
62FA38 call qword ptr [rax+10h]
# Shared request type and the group transfer path
892786 mov edx,[rsi+28h]
89278C mov ecx,1
892791 call 89CD60h
631F39 mov [rbp-10h],rax
631FA1 mov dword ptr [rbp+18h],5
632049 mov dword ptr [rsp+78h],3Ch
632080 call 822D90h
632696 cmp byte ptr [rcx+70h],0
63269D jne short 6326A6h
63269F call 630310h
6326A6 call 62FC10h
6305E8 call 7B3DC0h
62FD90 call 631150h
4B5518 call 4B1F10h
4B233A call 4B3D10h
4B26BD call 2D5530h
4B26C2 movzx ebx,al
4B2767 test bl,bl
4B2769 jne near ptr 4B282Ch
4B28CF call 4A45C0h
# Initialization, config and the silent path
2C1939 call 2EF240h
2C1949 mov [rcx+370h],rax
2EF328 call 2EE9E0h
2EEC78 mov word ptr [rdi+19Ch],100h
2EEC81 mov dword ptr [rdi+1A0h],1400000h
1F77C7 call 2365D0h
236911 mov ecx,[rax+230h]
236917 sub ecx,5
23691A cmp ecx,1
23691D jbe short 236942h
236923 mov rcx,[rax+370h]
236936 movzx edx,byte ptr [rax+0B0h]
23693D call 2F2550h
2F2550 mov rcx,[rcx+8]
2F2554 jmp near ptr 2F2070h
2006F8 mov [rdi+18h],rsi
2F2187 call 2F1060h
2F11C3 call 835920h
835942 xor r12d,r12d
835945 cmp [rcx+18h],r12
835949 je near ptr 835B31h
835B37 mov [rdi+10h],r12
835B43 mov byte ptr [rdi],0
2F1219 cmp qword ptr [rsp+120h],0
2F1222 je near ptr 2F138Bh
2F12FD cmp r8,1
2F1303 xor al,al
2F1317 call C79320h
2F131C test eax,eax
2F131E sete al
2F1321 xchg al,[r13+19Ch]
2F218C movzx eax,byte ptr [rsi+19Ch]
2F2194 test al,al
2F2196 jne short 2F220Ah
2F2209 ret
2F220A movzx eax,byte ptr [rsi+19Dh]
2F2522 call 2F0440h
2F0536 mov [rbp-80h],rax
2F0877 mov dword ptr [rbp-58h],9
2F090D mov dword ptr [rsp+38h],3Ch
2F0944 call 822D90h
2EE43E call 2F27C0h
2F2A5F call 7B3DC0h
2EFCF5 call 2F0130h
2F0347 mov dword ptr [rsp+38h],3Bh
2F037C call 822D90h
# Dictionary selection, separate from the enable flag
2EECD1 lea r14,[rdi+200h]
2EECDF mov dword ptr [rsp+20h],980080h
2EECE7 mov dword ptr [rsp+24h],9C0099h
2EED1D lea rsi,[rsp+20h]
2EED7C movzx ecx,word ptr [rsi]
2EED7F mov [rax+1Ah],cx
2EEDBB add rsi,2
2EEDBF lea rax,[rsp+28h]
2EEDC4 cmp rsi,rax
2EEDD0 jmp near ptr 2EED30h
2F1ABB je near ptr 2F1E0Dh
2F1AEF mov byte ptr [rsp+80h],2Ch
2F1CBB cmp qword ptr [rsp+28h],0
2F1CC1 je near ptr 2F1D7Fh
2F1CF4 lea rsi,[rdi+200h]
2F1D5C mov [rsi],rax
2F1D69 mov [rsi+8],rax
2F2971 mov rdx,[rsi+200h]
2F2984 call 2EE190h
2F2992 mov rax,[rsi+208h]
2F2A0F mov byte ptr [rsp+70h],1
2F2A43 lea rax,[rsp+60h]
2F2A48 mov [rsp+20h],rax
630588 mov byte ptr [rsp+0C0h],0
6305C1 lea rax,[rsp+0B0h]
6305C9 mov [rsp+20h],rax
7B4111 mov r13,[rsp+530h]
7B4119 mov [rsp+38h],r13
7B413C mov r8d,80h
7B4147 call 7AFDD0h
7B415D mov r8d,82h
7B417E mov r8d,8Fh
7B435E mov r8d,99h
7B4369 call 7B1320h
7B4387 mov r8d,98h
7B4392 call 7B15A0h
7B43B0 mov r8d,9Ch
7B43BB call 7B1320h
7AFE04 xor esi,esi
7AFE10 cmp [r9+10h],sil
7AFE14 je short 7AFE51h
7AFE23 cmp [rax+1Ah],r12w
7AFE40 jne near ptr 7B03FCh
7AFE4B jb near ptr 7B03FCh
7B135A cmp [r8+10h],dil
7B1370 cmp [rax+1Ah],bx
7B1397 jb near ptr 7B1551h
7B15DA cmp [r8+10h],dil
7B15F0 cmp [rax+1Ah],bx
7B1617 jb near ptr 7B17D1h
"""}


def verify_all():
    return [row for key in ('U', 'S', 'L') for row in verify(Image(key))]

if __name__ == '__main__':
    rows = verify_all()
    with OUTPUT.open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.writer(stream)
        writer.writerow(['Module', 'Kind', 'RVA', 'VerifiedValue'])
        writer.writerows(rows)
    print(len(rows), 'unique static checks passed for', ', '.join(HASHES))
