use super::*;
/// RFC 9001, приложение A.2: защищённый пакет Initial клиента.
const RFC_CLIENT_INITIAL: &str = "\
c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11\
d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399\
1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c\
8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212\
30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5\
457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208\
4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec\
4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3\
485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db\
059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c\
7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8\
9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556\
be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74\
68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a\
c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00\
f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632\
291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964\
25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd\
14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff\
ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198\
e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd\
c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73\
203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f\
cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e\
fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade\
a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047\
90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2\
162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4\
40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0\
6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e\
8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0\
be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400\
54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab\
760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9\
f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4\
056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064\
7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241\
e221af44860018ab0856972e194cd934";

/// RFC 9001, приложение A.2: тот же пакет без защиты — кадр CRYPTO с ClientHello;
/// за ним до конца одни нули (заполняющие кадры).
const RFC_CLIENT_HELLO: &str = "\
060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868\
04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578\
616d706c652e636f6dff01000100000a00080006001d00170018001000070005\
04616c706e000500050100000000003300260024001d00209370b2c9caa47fba\
baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400\
0d0010000e0403050306030203080408050806002d00020101001c0002400100\
3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000\
75300901100f088394c8f03e51570806048000ffff";

/// RFC 9001, приложение A.3: пакет Initial сервера — ключами клиента не открывается.
const RFC_SERVER_INITIAL: &str = "\
cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a\
5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3\
dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84\
022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4\
2158407dd074ee";

fn unhex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// Датаграмма с заголовком Initial: `first` — первый байт, `token` — маркер
/// доступа, `body` — защищённая часть.
fn datagram(first: u8, version: u32, token: &[u8], body: &[u8]) -> Vec<u8> {
    let mut data = vec![first];
    data.extend_from_slice(&version.to_be_bytes());
    data.extend_from_slice(&[8, 1, 2, 3, 4, 5, 6, 7, 8]); // DCID
    data.push(0); // без SCID
    let len = token.len() as u64;
    data.extend_from_slice(&[0x40 | (len >> 8) as u8, len as u8]);
    data.extend_from_slice(token);
    let len = body.len() as u64;
    assert!(len < 16384);
    data.extend_from_slice(&[0x40 | (len >> 8) as u8, len as u8]);
    data.extend_from_slice(body);
    data
}

#[test]
fn keys_match_rfc_9001_appendix_a1() {
    let keys = InitialKeys::derive(&unhex("8394c8f03e515708"), 1);
    assert_eq!(hex(&keys.key), "1f369613dd76d5467730efcbe3b1a22d");
    assert_eq!(hex(&keys.iv), "fa044b2f42a3fd3b46fb255c");
    assert_eq!(hex(&keys.hp), "9f50449e04a0e810283a1e9933adedd2");
    // Другая версия и другой идентификатор дают другие ключи.
    assert_ne!(
        keys,
        InitialKeys::derive(&unhex("8394c8f03e515708"), 0x6b33_43cf)
    );
    assert_ne!(keys, InitialKeys::derive(&unhex("8394c8f03e515709"), 1));
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn decrypts_the_client_initial_from_rfc_9001() {
    let packet = unhex(RFC_CLIENT_INITIAL);
    assert_eq!(packet.len(), 1200);
    assert!(is_initial(&packet));
    let hello = unhex(RFC_CLIENT_HELLO);
    let mut clean = [0xAA; BUFFER_LEN];
    let len = decrypt_initial(&packet, &mut clean).unwrap();
    // 4 байта номера и 16 байт метки сняты; остальное — кадры.
    assert_eq!(len, 1182 - 4 - 16);
    assert_eq!(&clean[..hello.len()], &hello[..]);
    assert!(clean[hello.len()..len].iter().all(|&byte| byte == 0));
    let mut crypto = [0x55; BUFFER_LEN];
    assert_eq!(
        initial_sni(&packet, &mut clean, &mut crypto),
        Some(&b"example.com"[..])
    );
}

#[test]
fn server_and_tampered_packets_are_rejected() {
    let (mut clean, mut crypto) = ([0; BUFFER_LEN], [0; BUFFER_LEN]);
    let server = unhex(RFC_SERVER_INITIAL);
    assert!(initial_sni(&server, &mut clean, &mut crypto).is_none());
    // Изменённый байт защищённой части — метка не сходится.
    let mut packet = unhex(RFC_CLIENT_INITIAL);
    packet[900] ^= 0x01;
    assert!(initial_sni(&packet, &mut clean, &mut crypto).is_none());
    // Изменённый идентификатор — другие ключи.
    let mut packet = unhex(RFC_CLIENT_INITIAL);
    packet[6] ^= 0x01;
    assert!(initial_sni(&packet, &mut clean, &mut crypto).is_none());
}

#[test]
fn truncation_never_panics() {
    let packet = unhex(RFC_CLIENT_INITIAL);
    let (mut clean, mut crypto) = ([0; BUFFER_LEN], [0; BUFFER_LEN]);
    for cut in 0..packet.len() {
        let head = &packet[..cut];
        let _ = is_initial(head);
        assert!(
            initial_sni(head, &mut clean, &mut crypto).is_none(),
            "усечение до {cut}"
        );
    }
}

#[test]
fn is_initial_follows_zapret_conditions() {
    let body = vec![0u8; 250];
    let none: &[u8] = &[];
    assert!(is_initial(&datagram(0xC3, 1, none, &body)));
    assert!(
        is_initial(&datagram(0xC3, 0xff00_0016, none, &body)),
        "черновик 22"
    );
    assert!(
        is_initial(&datagram(0xC3, 0x1a2a_3a4a, none, &body)),
        "зарезервированная версия"
    );
    // Вторая версия QUIC: тип Initial — 01.
    assert!(is_initial(&datagram(0xD3, 0x6b33_43cf, none, &body)));
    assert!(!is_initial(&datagram(0xC3, 0x6b33_43cf, none, &body)));
    assert!(
        !is_initial(&datagram(0xD3, 1, none, &body)),
        "0-RTT первой версии"
    );

    // Короткая датаграмма и короткая защищённая часть не годятся.
    assert!(!is_initial(&datagram(0xC3, 1, none, &body[..200])));
    let token = vec![0u8; 200];
    assert!(!is_initial(&datagram(0xC3, 1, &token, &body[..90])));

    // Неизвестная версия, согласование версий, старый черновик, короткий заголовок.
    assert!(!is_initial(&datagram(0xC3, 0x1234_5678, none, &body)));
    assert!(!is_initial(&datagram(0xC3, 0, none, &body)));
    assert!(!is_initial(&datagram(0xC3, 0xff00_000a, none, &body)));
    assert!(!is_initial(&datagram(0x43, 1, none, &body)));
    assert!(!is_initial(&[]));

    // Без идентификатора назначения или со слишком длинными идентификаторами.
    let mut packet = datagram(0xC3, 1, none, &body);
    packet[5] = 0;
    assert!(!is_initial(&packet));
    let mut packet = datagram(0xC3, 1, none, &body);
    packet[5] = 21;
    assert!(!is_initial(&packet));
    let mut packet = datagram(0xC3, 1, none, &body);
    packet[6 + 8] = 21;
    assert!(!is_initial(&packet));
    // Объявленная длина больше датаграммы.
    let mut packet = datagram(0xC3, 1, none, &body);
    let at = packet.len() - body.len();
    packet[at - 1] = 0x7f;
    packet[at - 2] = 0xff;
    assert!(!is_initial(&packet));
}

#[test]
fn varint_is_decoded() {
    assert_eq!(varint(&[0x00]), Some((0, 1)));
    assert_eq!(varint(&[0x25]), Some((37, 1)));
    assert_eq!(varint(&[0x3b]), Some((59, 1)));
    assert_eq!(varint(&[0x7b, 0x25]), Some((15141, 2)));
    assert_eq!(
        varint(&[0x7b]),
        None,
        "старшие биты 01 требуют второго байта"
    );
    // Значения из RFC 9000, раздел 16: длины 1, 2, 4 и 8 байт.
    assert_eq!(varint(&[0x37]), Some((55, 1)));
    assert_eq!(varint(&[0x7b, 0xbd]), Some((15293, 2)));
    assert_eq!(varint(&[0x9d, 0x7f, 0x3e, 0x7d]), Some((494878333, 4)));
    assert_eq!(
        varint(&[0xc2, 0x19, 0x7c, 0x5a, 0x24, 0x6d, 0x89, 0xb6]),
        Some((151288789093681590, 8))
    );
    assert_eq!(varint(&[0x9d, 0x7f, 0x3e]), None);
    assert_eq!(varint(&[]), None);
    assert_eq!(varint(&[0xc2]), None);
}

#[test]
fn crypto_frames_are_joined() {
    let mut out = [0xEE; BUFFER_LEN];
    // Заполнение, CRYPTO(0, «abc»), эхо, CRYPTO(3, «def»), заполнение.
    let clean = [
        0, 6, 0, 3, b'a', b'b', b'c', 1, 6, 3, 3, b'd', b'e', b'f', 0, 0,
    ];
    assert_eq!(crypto_reassemble(&clean, &mut out), Some((6, true)));
    assert_eq!(&out[..6], b"abcdef");
    assert_eq!(out[6], 0, "за пределами данных — нули, а не прошлый пакет");
    // Кадры не по порядку тоже собираются правильно.
    let swapped = [6, 3, 3, b'd', b'e', b'f', 0, 6, 0, 3, b'a', b'b', b'c'];
    assert_eq!(crypto_reassemble(&swapped, &mut out), Some((6, true)));
    assert_eq!(&out[..6], b"abcdef");
    // С промежутком от нуля.
    let gapped = [6, 2, 2, b'd', b'e'];
    assert_eq!(crypto_reassemble(&gapped, &mut out), Some((4, false)));
    assert_eq!(&out[..4], b"\0\0de");
    // Чужой кадр, усечённый кадр и пустой текст.
    assert_eq!(crypto_reassemble(&[2, 0, 0], &mut out), None);
    assert_eq!(crypto_reassemble(&[6, 0], &mut out), None);
    assert_eq!(crypto_reassemble(&[], &mut out), None);
}
