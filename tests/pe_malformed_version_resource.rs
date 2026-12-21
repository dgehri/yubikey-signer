//! Signing a PE file whose version resource a strict parser rejects.
//!
//! In `VS_VERSIONINFO` the `wValueLength` of a `String` counts characters.
//! Some resource compilers write the size in bytes instead, and Windows loads
//! such a file and reads its version all the same. Mesa's
//! `libgallium_wgl.dll` is one: goblin's default parse fails on it with
//! "`ResourceString` `value_len` (115) exceeds available bytes (88)".
//!
//! A signature needs the headers, the section table, the certificate table
//! and the checksum, and none of the resources, so the file must sign. The
//! tests build a small DLL with that version resource and sign it with a
//! software key in place of the `YubiKey`.

use std::path::Path;

use openssl::asn1::Asn1Time;
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::ecdsa::EcdsaSig;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkcs7::{Pkcs7, Pkcs7Flags};
use openssl::pkey::{PKey, Private};
use openssl::stack::Stack;
use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509Builder, X509NameBuilder, X509};
use yubikey_signer::domain::pe::{calculate_pe_checksum, parse_pe, security_directory_offset};
use yubikey_signer::services::authenticode::OpenSslAuthenticodeSigner;
use yubikey_signer::{HashAlgorithm, SigningError};

const FILE_ALIGNMENT: usize = 0x200;
const SIZE_OF_HEADERS: usize = 0x400;
const TEXT_RVA: u32 = 0x1000;
/// Two file alignments, which brings the file to the 3072 bytes `parse_pe` asks for.
const TEXT_RAW_SIZE: usize = 0x400;
const RSRC_RVA: u32 = 0x2000;
const PE_OFFSET: usize = 0x80;
const SIZE_OF_OPTIONAL_HEADER: usize = 240;
const RT_VERSION: u32 = 16;

/// How the `wValueLength` of the version strings is written.
#[derive(Clone, Copy)]
enum ValueLength {
    /// In characters, as the format says.
    Characters,
    /// In bytes, as the resource compiler of the Mesa build writes it.
    Bytes,
}

fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn pad_to_dword(bytes: &mut Vec<u8>) {
    bytes.resize(bytes.len().next_multiple_of(4), 0);
}

/// One node of a version resource: the header, the key, the value and the
/// children, each aligned to 32 bits.
fn version_node(
    key: &str,
    value_type: u16,
    value_length: u16,
    value: &[u8],
    children: &[Vec<u8>],
) -> Vec<u8> {
    let mut node = vec![0u8; 2];
    node.extend_from_slice(&value_length.to_le_bytes());
    node.extend_from_slice(&value_type.to_le_bytes());
    node.extend_from_slice(&utf16z(key));
    pad_to_dword(&mut node);
    node.extend_from_slice(value);
    pad_to_dword(&mut node);
    for child in children {
        node.extend_from_slice(child);
        pad_to_dword(&mut node);
    }
    let length = u16::try_from(node.len()).expect("version node fits in 16 bits");
    node[0..2].copy_from_slice(&length.to_le_bytes());
    node
}

fn version_string(key: &str, text: &str, value_length: ValueLength) -> Vec<u8> {
    let value = utf16z(text);
    let length = match value_length {
        ValueLength::Characters => value.len() / 2,
        ValueLength::Bytes => value.len(),
    };
    let length = u16::try_from(length).expect("version string fits in 16 bits");
    version_node(key, 1, length, &value, &[])
}

/// A `VS_VERSIONINFO` with the strings of Mesa's `libgallium_wgl.dll`.
fn version_info(value_length: ValueLength) -> Vec<u8> {
    let strings = [
        ("CompanyName", "Mesa/X.org"),
        (
            "FileDescription",
            "Mesa3D desktop OpenGL drivers stack (x64)",
        ),
        ("FileVersion", "26.3.2.0"),
        ("InternalName", "libgallium_wgl.dll"),
        ("LegalCopyright", "Copyright (C) 2026"),
        ("OriginalFilename", "libgallium_wgl.dll"),
        ("ProductName", "Mesa3D"),
        ("ProductVersion", "26.3.2.0"),
    ]
    .map(|(key, text)| version_string(key, text, value_length));
    let string_table = version_node("040904B0", 0, 0, &[], &strings);
    let string_file_info = version_node("StringFileInfo", 0, 0, &[], &[string_table]);

    let translation = version_node("Translation", 0, 4, &[0x09, 0x04, 0xB0, 0x04], &[]);
    let var_file_info = version_node("VarFileInfo", 0, 0, &[], &[translation]);

    let mut fixed = Vec::new();
    for field in [
        0xFEEF_04BDu32, // dwSignature
        0x0001_0000,    // dwStrucVersion
        0x001A_0003,    // dwFileVersionMS: 26.3
        0x0002_0000,    // dwFileVersionLS: 2.0
        0x001A_0003,    // dwProductVersionMS
        0x0002_0000,    // dwProductVersionLS
        0x0000_003F,    // dwFileFlagsMask
        0,              // dwFileFlags
        0x0004_0004,    // dwFileOS: VOS_NT_WINDOWS32
        2,              // dwFileType: VFT_DLL
        0,              // dwFileSubtype
        0,              // dwFileDateMS
        0,              // dwFileDateLS
    ] {
        fixed.extend_from_slice(&field.to_le_bytes());
    }
    version_node(
        "VS_VERSION_INFO",
        0,
        u16::try_from(fixed.len()).expect("fixed file info fits in 16 bits"),
        &fixed,
        &[string_file_info, var_file_info],
    )
}

/// A resource directory with one entry, which is all each level needs here.
fn resource_directory(id: u32, offset_to_data: u32) -> Vec<u8> {
    let mut directory = vec![0u8; 12];
    directory.extend_from_slice(&0u16.to_le_bytes()); // NumberOfNamedEntries
    directory.extend_from_slice(&1u16.to_le_bytes()); // NumberOfIdEntries
    directory.extend_from_slice(&id.to_le_bytes());
    directory.extend_from_slice(&offset_to_data.to_le_bytes());
    directory
}

/// The `.rsrc` section: `RT_VERSION` / 1 / English (US) and its data.
fn resource_section(value_length: ValueLength) -> Vec<u8> {
    const SUBDIRECTORY: u32 = 0x8000_0000;
    let version = version_info(value_length);

    let mut section = resource_directory(RT_VERSION, SUBDIRECTORY | 0x18);
    section.extend_from_slice(&resource_directory(1, SUBDIRECTORY | 0x30));
    section.extend_from_slice(&resource_directory(0x0409, 0x48));
    // IMAGE_RESOURCE_DATA_ENTRY
    let data_offset = u32::try_from(section.len()).expect("small section") + 16;
    section.extend_from_slice(&(RSRC_RVA + data_offset).to_le_bytes());
    section.extend_from_slice(
        &u32::try_from(version.len())
            .expect("small version resource")
            .to_le_bytes(),
    );
    section.extend_from_slice(&[0u8; 8]); // CodePage, Reserved
    section.extend_from_slice(&version);
    section
}

fn put_u16(image: &mut [u8], offset: usize, value: u16) {
    image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(image: &mut [u8], offset: usize, value: u32) {
    image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(image: &mut [u8], offset: usize, value: u64) {
    image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

#[allow(clippy::too_many_arguments)]
fn put_section_header(
    image: &mut [u8],
    offset: usize,
    name: &[u8],
    virtual_size: usize,
    virtual_address: u32,
    raw_size: usize,
    raw_offset: usize,
    characteristics: u32,
) {
    let as_u32 = |value: usize| u32::try_from(value).expect("small image");
    image[offset..offset + name.len()].copy_from_slice(name);
    put_u32(image, offset + 8, as_u32(virtual_size));
    put_u32(image, offset + 12, virtual_address);
    put_u32(image, offset + 16, as_u32(raw_size));
    put_u32(image, offset + 20, as_u32(raw_offset));
    put_u32(image, offset + 36, characteristics);
}

/// A 64-bit DLL with a `.text` section and a version resource, and nothing
/// else: no entry point, no imports, no relocations.
fn dll_with_version_resource(value_length: ValueLength) -> Vec<u8> {
    let resources = resource_section(value_length);
    let rsrc_raw_size = resources.len().next_multiple_of(FILE_ALIGNMENT);
    let text_raw_offset = SIZE_OF_HEADERS;
    let rsrc_raw_offset = text_raw_offset + TEXT_RAW_SIZE;
    let mut image = vec![0u8; rsrc_raw_offset + rsrc_raw_size];

    // IMAGE_DOS_HEADER
    image[0..2].copy_from_slice(b"MZ");
    put_u32(&mut image, 0x3C, u32::try_from(PE_OFFSET).expect("small"));

    // IMAGE_FILE_HEADER
    image[PE_OFFSET..PE_OFFSET + 4].copy_from_slice(b"PE\0\0");
    let coff = PE_OFFSET + 4;
    put_u16(&mut image, coff, 0x8664); // Machine: AMD64
    put_u16(&mut image, coff + 2, 2); // NumberOfSections
    put_u16(
        &mut image,
        coff + 16,
        u16::try_from(SIZE_OF_OPTIONAL_HEADER).expect("small"),
    );
    put_u16(&mut image, coff + 18, 0x2022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL

    // IMAGE_OPTIONAL_HEADER64
    let optional = coff + 20;
    put_u16(&mut image, optional, 0x20B); // Magic: PE32+
    image[optional + 2] = 14; // MajorLinkerVersion
    put_u32(
        &mut image,
        optional + 4,
        u32::try_from(TEXT_RAW_SIZE).expect("small"),
    ); // SizeOfCode
    put_u32(
        &mut image,
        optional + 8,
        u32::try_from(rsrc_raw_size).expect("small"),
    ); // SizeOfInitializedData
    put_u32(&mut image, optional + 20, TEXT_RVA); // BaseOfCode
    put_u64(&mut image, optional + 24, 0x1_8000_0000); // ImageBase
    put_u32(&mut image, optional + 32, 0x1000); // SectionAlignment
    put_u32(
        &mut image,
        optional + 36,
        u32::try_from(FILE_ALIGNMENT).expect("small"),
    );
    put_u16(&mut image, optional + 40, 6); // MajorOperatingSystemVersion
    put_u16(&mut image, optional + 48, 6); // MajorSubsystemVersion
    put_u32(&mut image, optional + 56, RSRC_RVA + 0x1000); // SizeOfImage
    put_u32(
        &mut image,
        optional + 60,
        u32::try_from(SIZE_OF_HEADERS).expect("small"),
    );
    put_u16(&mut image, optional + 68, 3); // Subsystem: WINDOWS_CUI
    put_u16(&mut image, optional + 70, 0x0100); // DllCharacteristics: NX_COMPAT
    put_u64(&mut image, optional + 72, 0x10_0000); // SizeOfStackReserve
    put_u64(&mut image, optional + 80, 0x1000); // SizeOfStackCommit
    put_u64(&mut image, optional + 88, 0x10_0000); // SizeOfHeapReserve
    put_u64(&mut image, optional + 96, 0x1000); // SizeOfHeapCommit
    put_u32(&mut image, optional + 108, 16); // NumberOfRvaAndSizes
    let resource_directory_entry = optional + 112 + 2 * 8;
    put_u32(&mut image, resource_directory_entry, RSRC_RVA);
    put_u32(
        &mut image,
        resource_directory_entry + 4,
        u32::try_from(resources.len()).expect("small"),
    );

    let section_table = optional + SIZE_OF_OPTIONAL_HEADER;
    put_section_header(
        &mut image,
        section_table,
        b".text",
        1,
        TEXT_RVA,
        TEXT_RAW_SIZE,
        text_raw_offset,
        0x6000_0020, // CNT_CODE | MEM_EXECUTE | MEM_READ
    );
    put_section_header(
        &mut image,
        section_table + 40,
        b".rsrc",
        resources.len(),
        RSRC_RVA,
        rsrc_raw_size,
        rsrc_raw_offset,
        0x4000_0040, // CNT_INITIALIZED_DATA | MEM_READ
    );

    image[text_raw_offset] = 0xC3; // ret
    image[rsrc_raw_offset..rsrc_raw_offset + resources.len()].copy_from_slice(&resources);
    image
}

/// A software key and its self-signed code signing certificate.
fn software_signer() -> (PKey<Private>, Vec<u8>) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("P-256 group");
    let key = PKey::from_ec_key(EcKey::generate(&group).expect("EC key")).expect("private key");

    let mut name = X509NameBuilder::new().expect("name builder");
    name.append_entry_by_text("CN", "yubikey-signer test certificate")
        .expect("common name");
    let name = name.build();

    let mut builder = X509Builder::new().expect("certificate builder");
    builder.set_version(2).expect("version");
    let serial = BigNum::from_u32(1)
        .and_then(|serial| serial.to_asn1_integer())
        .expect("serial number");
    builder.set_serial_number(&serial).expect("serial number");
    builder.set_subject_name(&name).expect("subject");
    builder.set_issuer_name(&name).expect("issuer");
    builder
        .set_not_before(&Asn1Time::days_from_now(0).expect("not before"))
        .expect("not before");
    builder
        .set_not_after(&Asn1Time::days_from_now(1).expect("not after"))
        .expect("not after");
    builder.set_pubkey(&key).expect("public key");
    builder
        .append_extension(
            KeyUsage::new()
                .digital_signature()
                .build()
                .expect("key usage"),
        )
        .expect("key usage");
    builder
        .append_extension(
            ExtendedKeyUsage::new()
                .code_signing()
                .build()
                .expect("extended key usage"),
        )
        .expect("extended key usage");
    builder
        .sign(&key, MessageDigest::sha256())
        .expect("self-signature");
    let certificate = builder.build().to_der().expect("certificate DER");
    (key, certificate)
}

/// Sign `pe` the way the local signing path does, with the software key
/// answering for the `YubiKey`.
fn sign_with_software_key(pe: &[u8]) -> Result<Vec<u8>, SigningError> {
    let (key, certificate) = software_signer();
    let ec_key = key.ec_key().expect("EC key");
    let signer = OpenSslAuthenticodeSigner::new(&certificate, HashAlgorithm::Sha256)?;
    parse_pe(pe)?;
    signer.create_signed_pe_openssl(
        pe,
        |hash| {
            EcdsaSig::sign(hash, &ec_key)
                .and_then(|signature| signature.to_der())
                .map_err(|e| SigningError::CryptographicError(format!("software signature: {e}")))
        },
        None,
        true,
    )
}

/// Sign `pe` the way the remote signing path does: the hash to be signed goes
/// to the key, here the software key in place of the proxy, and the signature
/// that comes back is embedded.
fn sign_remotely_with_software_key(pe: &[u8]) -> Result<Vec<u8>, SigningError> {
    let (key, certificate) = software_signer();
    let ec_key = key.ec_key().expect("EC key");
    let signer = OpenSslAuthenticodeSigner::new(&certificate, HashAlgorithm::Sha256)?;
    let context = signer.compute_tbs_hash_with_context(pe)?;
    let signature = EcdsaSig::sign(&context.tbs_hash, &ec_key)
        .and_then(|signature| signature.to_der())
        .map_err(|e| SigningError::CryptographicError(format!("software signature: {e}")))?;
    signer.create_signed_pe_with_context(pe, &context, &signature, None)
}

fn read_u32(bytes: &[u8], offset: usize) -> usize {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("four bytes")) as usize
}

/// Check everything about a signed file that can be checked without Windows:
/// the image is unchanged, the certificate table is the last thing in the
/// file, the checksum is right, and the PKCS#7 in the table carries a
/// signature that verifies over the Authenticode digest of the file.
fn assert_signed_structure(unsigned: &[u8], signed: &[u8]) {
    let padded_len = unsigned.len().next_multiple_of(8);
    let security_directory = security_directory_offset(signed).expect("security directory");
    let table_offset = read_u32(signed, security_directory);
    let table_size = read_u32(signed, security_directory + 4);
    assert_eq!(
        table_offset, padded_len,
        "certificate table follows the image"
    );
    assert_eq!(
        table_offset + table_size,
        signed.len(),
        "certificate table ends the file"
    );

    // Outside the checksum and the security directory entry the image is as it was.
    let pe_offset = read_u32(signed, 0x3C);
    let checksum_offset = pe_offset + 24 + 64;
    let mut image = signed[..unsigned.len()].to_vec();
    image[checksum_offset..checksum_offset + 4]
        .copy_from_slice(&unsigned[checksum_offset..checksum_offset + 4]);
    image[security_directory..security_directory + 8].fill(0);
    assert_eq!(image, unsigned, "signing changed the image");

    assert_eq!(
        read_u32(signed, checksum_offset),
        calculate_pe_checksum(signed, checksum_offset) as usize,
        "checksum of the signed file"
    );

    let signer = hashing_signer();
    let digest = signer
        .compute_pe_hash(signed)
        .expect("digest of the signed file");
    assert_eq!(
        digest,
        signer
            .compute_pe_hash(unsigned)
            .expect("digest of the unsigned file"),
        "the signature does not change the Authenticode digest"
    );
    verify_signature(embedded_pkcs7(signed), &signer, &digest).expect("the signature verifies");
}

/// The DER of the PKCS#7 in the certificate table of a signed file.
fn embedded_pkcs7(signed: &[u8]) -> &[u8] {
    let security_directory = security_directory_offset(signed).expect("security directory");
    let table_offset = read_u32(signed, security_directory);
    let table_size = read_u32(signed, security_directory + 4);

    // WIN_CERTIFICATE: dwLength, wRevision 2.0, wCertificateType PKCS_SIGNED_DATA
    let certificate = &signed[table_offset..table_offset + table_size];
    assert_eq!(read_u32(certificate, 0), table_size);
    assert_eq!(&certificate[4..8], &[0x00, 0x02, 0x02, 0x00]);
    let pkcs7 = &certificate[8..];
    assert_eq!(pkcs7[0], 0x30, "PKCS#7 is a DER sequence");
    let der_length = match pkcs7[1] {
        0x82 => 4 + usize::from(u16::from_be_bytes([pkcs7[2], pkcs7[3]])),
        other => panic!("unexpected DER length form {other:#x}"),
    };
    &pkcs7[..der_length]
}

/// A signer to compute digests with. Its certificate plays no part in that.
fn hashing_signer() -> OpenSslAuthenticodeSigner {
    OpenSslAuthenticodeSigner::new(&software_signer().1, HashAlgorithm::Sha256).expect("signer")
}

/// Split the first DER element of `bytes` into its tag, its content and
/// what follows it.
fn der_element(bytes: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    let (&tag, rest) = bytes.split_first().ok_or("truncated DER element")?;
    let (&first, rest) = rest.split_first().ok_or("truncated DER length")?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7F);
        let digits = rest.get(..count).ok_or("truncated DER length")?;
        let length = digits
            .iter()
            .fold(0usize, |length, digit| (length << 8) | usize::from(*digit));
        (length, &rest[count..])
    };
    let content = rest.get(..length).ok_or("truncated DER content")?;
    Ok((tag, content, &rest[length..]))
}

/// The `SpcIndirectDataContent` a PKCS#7 `SignedData` encapsulates, with its
/// tag and length.
fn encapsulated_spc(pkcs7: &[u8]) -> Result<&[u8], String> {
    // ContentInfo ::= SEQUENCE { contentType, [0] EXPLICIT SignedData }
    let (_, content_info, _) = der_element(pkcs7)?;
    let (_, _, rest) = der_element(content_info)?;
    let (_, explicit, _) = der_element(rest)?;
    // SignedData ::= SEQUENCE { version, digestAlgorithms, contentInfo, ... }
    let (_, signed_data, _) = der_element(explicit)?;
    let (_, _, rest) = der_element(signed_data)?;
    let (_, _, rest) = der_element(rest)?;
    // contentInfo ::= SEQUENCE { contentType, [0] EXPLICIT SpcIndirectDataContent }
    let (_, inner_content_info, _) = der_element(rest)?;
    let (_, _, rest) = der_element(inner_content_info)?;
    let (tag, spc, _) = der_element(rest)?;
    if tag != 0xA0 {
        return Err(format!("no encapsulated content, found tag {tag:#x}"));
    }
    Ok(spc)
}

/// Verify the PKCS#7 `der` as the Authenticode signature of a file with the
/// Authenticode digest `digest`: it encapsulates the `SpcIndirectDataContent`
/// of that digest, and its signature over that content verifies with the
/// certificate it carries. The chain of that certificate is not checked: it
/// is the self-signed test certificate.
fn verify_signature(
    der: &[u8],
    signer: &OpenSslAuthenticodeSigner,
    digest: &[u8],
) -> Result<(), String> {
    let expected = signer
        .create_spc_content(digest)
        .map_err(|e| format!("SpcIndirectDataContent: {e}"))?;
    let embedded = encapsulated_spc(der)?;
    if embedded != expected {
        return Err("the PKCS#7 does not encapsulate the digest of the file".into());
    }

    // OpenSSL does not find content of a type other than data by itself. What
    // is signed is the content of the SEQUENCE, without its tag and length.
    let (_, signed_content, _) = der_element(embedded)?;
    let pkcs7 = Pkcs7::from_der(der).map_err(|e| e.to_string())?;
    let store = X509StoreBuilder::new().map_err(|e| e.to_string())?.build();
    let certificates = Stack::<X509>::new().map_err(|e| e.to_string())?;
    pkcs7
        .verify(
            &certificates,
            &store,
            Some(signed_content),
            None,
            Pkcs7Flags::NOVERIFY,
        )
        .map_err(|e| e.to_string())
}
/// Ask Windows whether the signature of `path` verifies. The test
/// certificate is not trusted, so the right answer is an Authenticode
/// signature that fails with `CERT_E_UNTRUSTEDROOT`, which Windows reports
/// once the digest and the signature have verified. `Get-AuthenticodeSignature`
/// has no status of its own for it: it answers `UnknownError` and gives the
/// system's message for the error, as it does for others it has no name for.
#[cfg(target_os = "windows")]
fn assert_windows_accepts_signature(path: &Path) {
    const CERT_E_UNTRUSTEDROOT: i32 = 0x800B_0109_u32 as i32;
    let command = format!(
        "$signature = Get-AuthenticodeSignature -LiteralPath '{}'; \
         $untrustedRoot = (New-Object ComponentModel.Win32Exception ([int]{CERT_E_UNTRUSTEDROOT})).Message; \
         '{{0}}|{{1}}|{{2}}' -f $signature.Status, $signature.SignatureType, \
         ($signature.StatusMessage -eq $untrustedRoot)",
        // An apostrophe in the path would end the quoted string.
        path.display().to_string().replace('\'', "''")
    );
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &command])
        // A PSModulePath inherited from PowerShell 7 keeps Windows PowerShell
        // from loading its own security module.
        .env_remove("PSModulePath")
        .output()
        .expect("run PowerShell");
    let answer = String::from_utf8_lossy(&output.stdout).trim().to_string();
    assert!(
        output.status.success() && !answer.is_empty(),
        "Get-AuthenticodeSignature failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        answer, "UnknownError|Authenticode|True",
        "Windows does not report a verified signature under an untrusted root"
    );
}
#[cfg(not(target_os = "windows"))]
fn assert_windows_accepts_signature(_path: &Path) {}

#[test]
fn fixture_is_what_a_strict_parser_rejects() {
    let well_formed = dll_with_version_resource(ValueLength::Characters);
    goblin::pe::PE::parse(&well_formed).expect("the fixture is a well-formed PE file");

    // If this stops failing, goblin has learnt to read such a resource and
    // the fixture no longer shows what the signer has to cope with.
    let malformed = dll_with_version_resource(ValueLength::Bytes);
    let error = goblin::pe::PE::parse(&malformed)
        .expect_err("a strict parse rejects wValueLength in bytes")
        .to_string();
    assert!(
        error.contains("ResourceString value_len"),
        "unexpected error: {error}"
    );
}

#[test]
fn parses_pe_with_malformed_version_resource() {
    let malformed = dll_with_version_resource(ValueLength::Bytes);
    let info = parse_pe(&malformed).expect("a malformed version resource does not stop parsing");
    assert_eq!(info.checksum_offset, PE_OFFSET + 24 + 64);
    assert_eq!(info.pe.sections.len(), 2);
}

/// Tolerating the resources does not extend to what a signature needs: the
/// headers and the section table still have to be right.
#[test]
fn rejects_malformed_headers_and_section_table() {
    type Damage = fn(&mut [u8]);
    let cases: [(&str, Damage); 4] = [
        ("PE header beyond the end of the file", |image| {
            put_u32(image, 0x3C, 0x7FFF_FFF0);
        }),
        ("no PE signature", |image| {
            image[PE_OFFSET..PE_OFFSET + 4].copy_from_slice(b"PX\0\0");
        }),
        ("unknown optional header magic", |image| {
            put_u16(image, PE_OFFSET + 24, 0x0BAD);
        }),
        ("section table beyond the end of the file", |image| {
            put_u16(image, PE_OFFSET + 4 + 2, 0xFFFF); // NumberOfSections
        }),
    ];

    for (name, damage) in cases {
        let mut image = dll_with_version_resource(ValueLength::Bytes);
        damage(&mut image);
        assert!(parse_pe(&image).is_err(), "parse_pe accepted: {name}");
        assert!(
            sign_with_software_key(&image).is_err(),
            "signing accepted: {name}"
        );
    }
}

#[test]
fn signs_pe_with_malformed_version_resource() {
    let malformed = dll_with_version_resource(ValueLength::Bytes);
    let signed = sign_with_software_key(&malformed).expect("the file signs");
    assert_signed_structure(&malformed, &signed);

    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("malformed_version_resource.dll");
    std::fs::write(&path, &signed).expect("write the signed file");
    assert_windows_accepts_signature(&path);
}

#[test]
fn signs_pe_with_malformed_version_resource_remotely() {
    let malformed = dll_with_version_resource(ValueLength::Bytes);
    let signed = sign_remotely_with_software_key(&malformed).expect("the file signs");
    assert_signed_structure(&malformed, &signed);

    let directory = tempfile::tempdir().expect("temporary directory");
    let path = directory.path().join("malformed_version_resource.dll");
    std::fs::write(&path, &signed).expect("write the signed file");
    assert_windows_accepts_signature(&path);
}

/// The check the signing tests rely on has to fail for a signature that
/// does not belong to the file.
#[test]
fn signature_verification_rejects_what_was_not_signed() {
    let malformed = dll_with_version_resource(ValueLength::Bytes);
    let signed = sign_with_software_key(&malformed).expect("the file signs");
    let der = embedded_pkcs7(&signed);
    let signer = hashing_signer();
    let digest = signer.compute_pe_hash(&signed).expect("digest");
    verify_signature(der, &signer, &digest).expect("the signature verifies");

    // Another file: one byte of the code changed.
    let mut changed = signed.clone();
    changed[SIZE_OF_HEADERS] ^= 0xFF;
    let changed_digest = signer.compute_pe_hash(&changed).expect("digest");
    assert_ne!(changed_digest, digest);
    verify_signature(der, &signer, &changed_digest)
        .expect_err("the signature is not one of the changed file");

    // The digest of that other file put into the signature, with the signed
    // attributes and the signature value as they were.
    let position = der
        .windows(digest.len())
        .position(|window| window == digest)
        .expect("the PKCS#7 holds the digest");
    let mut redirected = der.to_vec();
    redirected[position..position + digest.len()].copy_from_slice(&changed_digest);
    verify_signature(&redirected, &signer, &changed_digest)
        .expect_err("a replaced digest is not covered by the signature");

    // Another signature: the ECDSA signature value ends the PKCS#7.
    let mut forged = der.to_vec();
    let last = forged.len() - 1;
    forged[last] ^= 0xFF;
    verify_signature(&forged, &signer, &digest).expect_err("a changed signature does not verify");
}
/// Sign a file of your own with the software key:
///
/// ```text
/// YUBIKEY_SIGNER_TEST_PE_INPUT=in.dll YUBIKEY_SIGNER_TEST_PE_OUTPUT=out.dll \
///     cargo test --test pe_malformed_version_resource -- --ignored
/// ```
#[test]
#[ignore = "needs YUBIKEY_SIGNER_TEST_PE_INPUT and YUBIKEY_SIGNER_TEST_PE_OUTPUT"]
fn signs_external_pe_with_software_key() {
    let input = std::env::var_os("YUBIKEY_SIGNER_TEST_PE_INPUT")
        .expect("YUBIKEY_SIGNER_TEST_PE_INPUT names the file to sign");
    let output = std::env::var_os("YUBIKEY_SIGNER_TEST_PE_OUTPUT")
        .expect("YUBIKEY_SIGNER_TEST_PE_OUTPUT names the signed file");
    let unsigned = std::fs::read(&input).expect("read the input file");

    let signed = sign_with_software_key(&unsigned).expect("the file signs");
    assert_signed_structure(&unsigned, &signed);
    std::fs::write(&output, &signed).expect("write the signed file");
    assert_windows_accepts_signature(Path::new(&output));
}
