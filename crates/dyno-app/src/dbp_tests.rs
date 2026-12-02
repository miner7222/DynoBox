use super::*;

#[test]
fn parse_method_const_op() {
    let doc: DbpDocument = toml::from_str(
        r#"
name = "t"
[[op]]
kind = "method_const_bool"
partition = "system"
file = "system/priv-app/X/X.apk"
class = "Lcom/x/Y;"
method = "isZuiRow"
value = true
"#,
    )
    .unwrap();
    assert_eq!(doc.ops.len(), 1);
    let op = doc
        .ops
        .iter()
        .find(|op| matches!(op, DbpOp::MethodConstBool { method, .. } if method == "isZuiRow"))
        .expect("method_const_bool op");
    match op {
        DbpOp::MethodConstBool {
            proto,
            value,
            method,
            ..
        } => {
            assert_eq!(proto, "()Z"); // defaulted
            assert!(*value);
            assert_eq!(method, "isZuiRow");
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn parse_method_nop_op() {
    let doc: DbpDocument = toml::from_str(
        r#"
name = "t"
[[op]]
kind = "method_nop"
partition = "system"
file = "system/priv-app/X/X.apk"
class = "Lcom/x/Y;"
method = "initTMSApplication"
proto = "(Landroid/content/Context;Z)V"
"#,
    )
    .unwrap();
    let op = doc
        .ops
        .iter()
        .find(|op| matches!(op, DbpOp::MethodNop { method, .. } if method == "initTMSApplication"))
        .expect("method_nop op");
    match op {
        DbpOp::MethodNop {
            class,
            method,
            proto,
            ..
        } => {
            assert_eq!(class, "Lcom/x/Y;");
            assert_eq!(method, "initTMSApplication");
            assert_eq!(proto, "(Landroid/content/Context;Z)V");
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn axml_collapse_and_background_round_trip() {
    use crate::axml::{build_test_axml, parse_axml_elements};

    let xml = build_test_axml();
    let zip = build_test_zip(&[("res/layout.xml", &xml, 0, 0)]);
    let mut patched = zip.clone();
    // Collapse the synthetic node (id 0x7f090001, dim height + ref
    // margin): height and margin go to zero.
    assert!(force_axml_collapse(&mut patched, 0x7f090001, 1).unwrap());
    let layout = parse_zip_central_directory(&patched).unwrap();
    let entry = layout
        .entries
        .iter()
        .find(|e| e.name == "res/layout.xml")
        .unwrap();
    let data = &patched[entry.data_start..entry.data_start + entry.compressed_size];
    let elements = parse_axml_elements(data).expect("patched parses");
    assert_eq!(elements.len(), 1);
    let get = |name: &str| {
        elements[0]
            .attrs
            .iter()
            .find(|a| {
                a.ns.as_deref() == Some("http://schemas.android.com/apk/res/android")
                    && a.name.as_deref() == Some(name)
            })
            .expect("attr present")
            .clone()
    };
    let height = get("layout_height");
    assert_eq!((height.data_type, height.data), (0x05, 0));
    let margin = get("layout_marginTop");
    assert_eq!((margin.data_type, margin.data), (0x05, 0));
    // Same size: STORED entry keeps its length.
    assert_eq!(patched.len(), zip.len());

    // Background swap on the same node.
    let mut patched_bg = zip.clone();
    assert!(force_axml_background(&mut patched_bg, 0x7f090001, 0x7f080099, 1).unwrap());
    let layout_bg = parse_zip_central_directory(&patched_bg).unwrap();
    let entry_bg = layout_bg
        .entries
        .iter()
        .find(|e| e.name == "res/layout.xml")
        .unwrap();
    let data_bg = &patched_bg[entry_bg.data_start..entry_bg.data_start + entry_bg.compressed_size];
    let elements_bg = parse_axml_elements(data_bg).expect("patched parses");
    let bg = elements_bg[0]
        .attrs
        .iter()
        .find(|a| a.name.as_deref() == Some("background"))
        .expect("bg present");
    assert_eq!((bg.data_type, bg.data), (0x01, 0x7f080099));

    // Refusals: unknown node, wrong count, zero ids.
    let mut untouched = zip.clone();
    assert!(!force_axml_collapse(&mut untouched, 0x7f090002, 1).unwrap());
    assert_eq!(untouched, zip);
    assert!(!force_axml_collapse(&mut patched.clone(), 0x7f090001, 2).unwrap());
    assert!(!force_axml_collapse(&mut untouched, 0, 1).unwrap());
    assert!(!force_axml_background(&mut untouched, 0x7f090001, 0, 1).unwrap());

    // Data-descriptor entries get their descriptor CRC/sizes updated too.
    // Use a DEFLATED entry so comp and uncomp sizes differ (this is what
    // catches a misplaced descriptor write).
    use std::io::{Read as _, Write as _};
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&xml).unwrap();
    let deflated = enc.finish().unwrap();
    assert_ne!(deflated.len(), xml.len());
    let mut zip_dd = build_test_zip(&[("res/layout.xml", &deflated, 8, 0x08)]);
    // The builder records raw lengths; fix the uncompressed sizes to the
    // inflated length (local + central + descriptor).
    {
        let layout0 = parse_zip_central_directory(&zip_dd).unwrap();
        let e0 = layout0
            .entries
            .iter()
            .find(|e| e.name == "res/layout.xml")
            .unwrap();
        let uncomp = xml.len() as u32;
        for off in [
            e0.local_header_offset + 22,
            e0.cd_comp_size_offset + 4,
            // Builder writes the descriptor with signature.
            e0.data_start + e0.compressed_size + 12,
        ] {
            zip_dd[off..off + 4].copy_from_slice(&uncomp.to_le_bytes());
        }
    }
    // Patch the stored-central view of the entry to describe deflated
    // bytes: the builder writes raw sizes, so fix up comp/uncomp.
    let mut patched_dd = zip_dd.clone();
    assert!(force_axml_collapse(&mut patched_dd, 0x7f090001, 1).unwrap());
    assert_eq!(patched_dd.len(), zip_dd.len());
    let layout_dd = parse_zip_central_directory(&patched_dd).unwrap();
    let entry_dd = layout_dd
        .entries
        .iter()
        .find(|e| e.name == "res/layout.xml")
        .unwrap();
    assert!(entry_dd.uses_data_descriptor);
    assert_eq!(entry_dd.compression_method, 8);
    // Inflated content is patched.
    let inflated = {
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(
            &patched_dd[entry_dd.data_start..entry_dd.data_start + entry_dd.compressed_size],
        )
        .read_to_end(&mut out)
        .unwrap();
        out
    };
    assert_eq!(inflated.len(), xml.len());
    let elements_dd = parse_axml_elements(&inflated).expect("patched parses");
    let height_dd = elements_dd[0]
        .attrs
        .iter()
        .find(|a| a.name.as_deref() == Some("layout_height"))
        .expect("height present");
    assert_eq!((height_dd.data_type, height_dd.data), (0x05, 0));
    // Descriptor body (sig + crc + sizes) sits right after the data.
    let dd_at = entry_dd.data_start + entry_dd.compressed_size;
    let read_crc = |off: usize| u32::from_le_bytes(patched_dd[off..off + 4].try_into().unwrap());
    assert_eq!(read_crc(dd_at), 0x08074B50);
    assert_eq!(
        read_crc(dd_at + 4),
        read_crc(entry_dd.local_header_crc_offset)
    );
    // Comp slot tracks the new compressed size; uncomp slot is untouched.
    assert_eq!(read_crc(dd_at + 8) as usize, entry_dd.compressed_size);
    assert_eq!(read_crc(dd_at + 12) as usize, xml.len());
    // Local + central + descriptor CRCs track the INFLATED content (zip
    // CRCs are always over uncompressed bytes).
    assert_eq!(
        read_crc(entry_dd.local_header_crc_offset),
        crc32_ieee(&inflated)
    );
    assert_eq!(read_crc(entry_dd.cd_crc_offset), crc32_ieee(&inflated));
    assert_eq!(read_crc(dd_at + 4), crc32_ieee(&inflated));
}

#[test]
fn axml_edit_keeps_footprint_with_local_extra_field() {
    use crate::axml::{build_test_axml, parse_axml_elements};
    use std::io::{Read as _, Write as _};

    let xml = build_test_axml();
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&xml).unwrap();
    let deflated = enc.finish().unwrap();

    // Deflated entry carrying a non-empty local extra field, as
    // zipalign/aapt2-padded real APK entries do. The builder records raw
    // lengths, so pin the uncompressed size afterwards.
    let mut zip = build_test_zip_ex(&[("res/layout.xml", &deflated, 8, 0, 8)]);
    {
        let layout0 = parse_zip_central_directory(&zip).unwrap();
        let e0 = layout0
            .entries
            .iter()
            .find(|e| e.name == "res/layout.xml")
            .unwrap();
        let uncomp = xml.len() as u32;
        for off in [e0.local_header_offset + 22, e0.cd_comp_size_offset + 4] {
            zip[off..off + 4].copy_from_slice(&uncomp.to_le_bytes());
        }
    }

    let original_len = zip.len();
    let mut patched = zip.clone();
    assert!(
        force_axml_collapse(&mut patched, 0x7f090001, 1).unwrap(),
        "collapse must land when the entry has a local extra field"
    );
    assert_eq!(patched.len(), original_len, "archive footprint preserved");

    // The headers still describe the stored data: inflating the entry
    // yields the edited AXML.
    let layout = parse_zip_central_directory(&patched).unwrap();
    let entry = layout
        .entries
        .iter()
        .find(|e| e.name == "res/layout.xml")
        .unwrap();
    // Single-entry archive: the entry data must still end exactly where the
    // central directory begins (nothing shifted by the grown extra field).
    let eocd = patched.len() - 22;
    let cd_off = u32::from_le_bytes(patched[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    assert_eq!(entry.data_start + entry.compressed_size, cd_off);
    let mut out = Vec::new();
    flate2::read::DeflateDecoder::new(
        &patched[entry.data_start..entry.data_start + entry.compressed_size],
    )
    .read_to_end(&mut out)
    .unwrap();
    assert_eq!(out.len(), xml.len());
    let elements = parse_axml_elements(&out).expect("patched parses");
    let height = elements[0]
        .attrs
        .iter()
        .find(|a| a.name.as_deref() == Some("layout_height"))
        .expect("height present");
    assert_eq!((height.data_type, height.data), (0x05, 0));

    // Re-applying to an entry whose local extra field was already grown by
    // a previous run (a resign re-run over an already-patched image) must
    // stay footprint-preserving too.
    let mut again = patched.clone();
    assert!(force_axml_collapse(&mut again, 0x7f090001, 1).unwrap());
    assert_eq!(again.len(), original_len);
}

#[test]
fn parse_zip_entry_replace_op() {
    let doc: DbpDocument = toml::from_str(
        r#"
name = "t"
[[op]]
kind = "zip_entry_replace"
partition = "system"
file = "system/media/bootanimation.zip"
entries = ["part1/a.png", "part1/b.png"]
payload = "89 50 4E 47"
"#,
    )
    .unwrap();
    assert_eq!(doc.ops.len(), 1);
    let op = doc
        .ops
        .iter()
        .find(|op| matches!(op, DbpOp::ZipEntryReplace { .. }))
        .expect("zip_entry_replace op");
    match op {
        DbpOp::ZipEntryReplace {
            entries, payload, ..
        } => {
            assert_eq!(
                entries,
                &["part1/a.png".to_string(), "part1/b.png".to_string()]
            );
            assert_eq!(payload, "89 50 4E 47");
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn load_rejects_zip_entry_replace_without_entries() {
    let f = write_temp_dbp(
        r#"
name = "t"
[[op]]
kind = "zip_entry_replace"
partition = "system"
file = "system/media/bootanimation.zip"
entries = []
payload = "89 50"
"#,
    );
    assert!(load_dbp(f.path()).is_err());
}

#[test]
fn load_rejects_zip_entry_replace_duplicate_entries() {
    let f = write_temp_dbp(
        r#"
name = "t"
[[op]]
kind = "zip_entry_replace"
partition = "system"
file = "system/media/bootanimation.zip"
entries = ["part1/a.png", "part1/a.png"]
payload = "89 50"
"#,
    );
    assert!(load_dbp(f.path()).is_err());
}

#[test]
fn load_rejects_zip_entry_replace_bad_payload() {
    for payload in ["", "8 505", "89 ${x:u16}"] {
        let f = write_temp_dbp(&format!(
            r#"
name = "t"
[[op]]
kind = "zip_entry_replace"
partition = "system"
file = "system/media/bootanimation.zip"
entries = ["part1/a.png"]
payload = "{payload}"
"#
        ));
        assert!(load_dbp(f.path()).is_err(), "payload `{payload}`");
    }
}

/// Minimal STORED-only zip builder for `force_zip_entry_replace` tests:
/// `(name, data, method, flags)` tuples, no extra fields, no comment.
/// Entries with the data-descriptor flag (0x08) get zeroed local
/// sizes/CRC plus a trailing descriptor, like aapt output.
fn build_test_zip(entries: &[(&str, &[u8], u16, u16)]) -> Vec<u8> {
    let with_extra: Vec<(&str, &[u8], u16, u16, u16)> = entries
        .iter()
        .map(|(name, data, method, flags)| (*name, *data, *method, *flags, 0))
        .collect();
    build_test_zip_ex(&with_extra)
}

/// Like [`build_test_zip`], but each entry may carry a zero-filled local
/// extra field (real APK entries get these from zipalign / aapt2 padding).
fn build_test_zip_ex(entries: &[(&str, &[u8], u16, u16, u16)]) -> Vec<u8> {
    fn u16le(v: u16, out: &mut Vec<u8>) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    fn u32le(v: u32, out: &mut Vec<u8>) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    let mut zip = Vec::new();
    let mut central = Vec::new();
    for (name, data, method, flags, extra_len) in entries {
        let crc = crc32_ieee(data);
        let descriptor = flags & 0x08 != 0;
        let local_off = zip.len() as u32;
        zip.extend_from_slice(&0x04034B50u32.to_le_bytes());
        u16le(20, &mut zip);
        u16le(*flags, &mut zip);
        u16le(*method, &mut zip);
        u16le(0, &mut zip);
        u16le(0, &mut zip);
        u32le(if descriptor { 0 } else { crc }, &mut zip);
        u32le(if descriptor { 0 } else { data.len() as u32 }, &mut zip);
        u32le(if descriptor { 0 } else { data.len() as u32 }, &mut zip);
        u16le(name.len() as u16, &mut zip);
        u16le(*extra_len, &mut zip);
        zip.extend_from_slice(name.as_bytes());
        zip.resize(zip.len() + *extra_len as usize, 0);
        zip.extend_from_slice(data);
        if descriptor {
            zip.extend_from_slice(&0x08074B50u32.to_le_bytes());
            u32le(crc, &mut zip);
            u32le(data.len() as u32, &mut zip);
            u32le(data.len() as u32, &mut zip);
        }
        central.extend_from_slice(&0x02014B50u32.to_le_bytes());
        u16le(20, &mut central);
        u16le(20, &mut central);
        u16le(*flags, &mut central);
        u16le(*method, &mut central);
        u16le(0, &mut central);
        u16le(0, &mut central);
        u32le(crc, &mut central);
        u32le(data.len() as u32, &mut central);
        u32le(data.len() as u32, &mut central);
        u16le(name.len() as u16, &mut central);
        u16le(0, &mut central);
        u16le(0, &mut central);
        u16le(0, &mut central);
        u16le(0, &mut central);
        u32le(0, &mut central);
        u32le(local_off, &mut central);
        central.extend_from_slice(name.as_bytes());
    }
    let cd_off = zip.len() as u32;
    let cd_len = central.len() as u32;
    zip.extend_from_slice(&central);
    zip.extend_from_slice(&0x06054B50u32.to_le_bytes());
    u16le(0, &mut zip);
    u16le(0, &mut zip);
    u16le(entries.len() as u16, &mut zip);
    u16le(entries.len() as u16, &mut zip);
    u32le(cd_len, &mut zip);
    u32le(cd_off, &mut zip);
    u16le(0, &mut zip);
    zip
}

#[test]
fn zip_entry_replace_swaps_stored_data() {
    let data_a: Vec<u8> = (0..32u8).collect();
    let data_b: Vec<u8> = (100..112u8).collect();
    let mut zip = build_test_zip(&[("a.bin", &data_a, 0, 0), ("b.bin", &data_b, 0, 0)]);
    let payload = vec![0x89, 0x50, 0x4E, 0x47];
    let targets = ["a.bin".to_string(), "b.bin".to_string()];
    assert!(force_zip_entry_replace(&mut zip, &targets, &payload).unwrap());
    let layout = parse_zip_central_directory(&zip).unwrap();
    assert_eq!(layout.entries.len(), 2);
    for (entry, original_len) in layout.entries.iter().zip([32usize, 12usize]) {
        let data = &zip[entry.data_start..entry.data_start + entry.compressed_size];
        assert_eq!(data.len(), original_len);
        assert_eq!(&data[..payload.len()], payload.as_slice());
        assert!(data[payload.len()..].iter().all(|&b| b == 0));
        let expected_crc = crc32_ieee(data);
        assert_eq!(
            u32::from_le_bytes(
                zip[entry.local_header_crc_offset..entry.local_header_crc_offset + 4]
                    .try_into()
                    .unwrap()
            ),
            expected_crc
        );
        assert_eq!(
            u32::from_le_bytes(
                zip[entry.cd_crc_offset..entry.cd_crc_offset + 4]
                    .try_into()
                    .unwrap()
            ),
            expected_crc
        );
    }
}

#[test]
fn zip_entry_replace_is_all_or_nothing() {
    let data_a: Vec<u8> = (0..32u8).collect();
    let mut zip = build_test_zip(&[("a.bin", &data_a, 0, 0)]);
    let before = zip.clone();
    // Unknown entry: refused, buffer untouched.
    assert!(
        !force_zip_entry_replace(
            &mut zip,
            &["a.bin".to_string(), "missing.bin".to_string()],
            &[0x89, 0x50],
        )
        .unwrap()
    );
    assert_eq!(zip, before);
    // Deflated entry: refused even though the name resolves.
    let mut deflated = build_test_zip(&[("a.bin", &data_a, 8, 0)]);
    assert!(
        !force_zip_entry_replace(&mut deflated, &["a.bin".to_string()], &[0x89, 0x50],).unwrap()
    );
    assert_eq!(deflated, build_test_zip(&[("a.bin", &data_a, 8, 0)]));
    // Oversized payload: refused.
    let big = vec![0u8; 33];
    assert!(!force_zip_entry_replace(&mut zip, &["a.bin".to_string()], &big).unwrap());
    assert_eq!(zip, before);
    // Empty selector / empty payload: refused.
    assert!(!force_zip_entry_replace(&mut zip, &[], &[0x89]).unwrap());
    assert!(!force_zip_entry_replace(&mut zip, &["a.bin".to_string()], &[]).unwrap());
    assert_eq!(zip, before);
}

#[test]
fn method_nop_requires_void_proto() {
    let doc: DbpDocument = toml::from_str(
        r#"
name = "t"
[[op]]
kind = "method_nop"
partition = "system"
file = "system/priv-app/X/X.apk"
class = "Lcom/x/Y;"
method = "foo"
proto = "()I"
"#,
    )
    .unwrap();
    // Parses, but load-time validation rejects a non-void proto. Exercise
    // the validator via a temp file.
    let dir = std::env::temp_dir().join(format!("dbp_mnop_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("t.dbp");
    std::fs::write(
        &p,
        r#"name = "t"
[[op]]
kind = "method_nop"
partition = "system"
file = "system/priv-app/X/X.apk"
class = "Lcom/x/Y;"
method = "foo"
proto = "()I"
"#,
    )
    .unwrap();
    assert!(load_dbp(&p).is_err(), "non-void proto must be rejected");
    let _ = doc; // parsed form is fine; validation is the gate
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn parse_invoke_op_with_scan_method() {
    let doc: DbpDocument = toml::from_str(
        r#"
name = "t"
[[op]]
kind = "invoke_const_bool"
partition = "system"
file = "system/priv-app/X/X.apk"
scan_class = "Lcom/x/Scan;"
scan_method = "getChangedName"
target_class = "Lcom/x/Utils;"
target_method = "isRowVersion"
value = true
"#,
    )
    .unwrap();
    let op = doc
            .ops
            .iter()
            .find(|op| matches!(op, DbpOp::InvokeConstBool { scan_method: Some(m), .. } if m == "getChangedName"))
            .expect("invoke_const_bool op");
    match op {
        DbpOp::InvokeConstBool {
            scan_method, value, ..
        } => {
            assert_eq!(scan_method.as_deref(), Some("getChangedName"));
            assert!(*value);
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn parse_nop_invoke_op() {
    let doc: DbpDocument = toml::from_str(
        r#"
name = "t"
[[op]]
kind = "nop_invoke"
partition = "system"
file = "system/priv-app/X/X.apk"
scan_class = "Lcom/x/Scan;"
scan_method = "<init>"
target_class = "Ljava/util/List;"
target_method = "add"
proto = "(Ljava/lang/Object;)Z"
anchor_int = 0x7f12006d
"#,
    )
    .unwrap();
    let op = doc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::NopInvoke {
                    anchor_int: Some(0x7f12006d),
                    ..
                }
            )
        })
        .expect("nop_invoke op");
    match op {
        DbpOp::NopInvoke {
            scan_class,
            scan_method,
            target_class,
            target_method,
            proto,
            anchor_string,
            anchor_int,
            ..
        } => {
            assert_eq!(scan_class, "Lcom/x/Scan;");
            assert_eq!(scan_method, "<init>");
            assert_eq!(target_class, "Ljava/util/List;");
            assert_eq!(target_method, "add");
            assert_eq!(proto, "(Ljava/lang/Object;)Z");
            assert_eq!(anchor_string, &None);
            assert_eq!(anchor_int, &Some(0x7f12006d));
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn parse_force_view_gone_op() {
    let doc: DbpDocument = toml::from_str(
        r#"
name = "t"
[[op]]
kind = "force_view_gone"
partition = "system"
file = "system/priv-app/X/X.apk"
scan_class = "Lcom/x/MainActivity;"
scan_method = "initView"
view_ids = [0x7f0903f1, 0x7f0903d7]
scratch_reg = 1
"#,
    )
    .unwrap();
    let op = doc
            .ops
            .iter()
            .find(|op| matches!(op, DbpOp::ForceViewGone { scan_class, .. } if scan_class == "Lcom/x/MainActivity;"))
            .expect("force_view_gone op");
    match op {
        DbpOp::ForceViewGone {
            scan_class,
            scan_method,
            view_ids,
            scratch_reg,
            ..
        } => {
            assert_eq!(scan_class, "Lcom/x/MainActivity;");
            assert_eq!(scan_method, "initView");
            assert_eq!(view_ids, &vec![0x7f0903f1, 0x7f0903d7]);
            assert_eq!(*scratch_reg, 1);
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn parse_remoteviews_hide_op() {
    let doc: DbpDocument = toml::from_str(
        r#"
name = "t"
[[op]]
kind = "remoteviews_hide"
partition = "system"
file = "system/priv-app/X/X.apk"
scan_class = "Lcom/x/Widget;"
scan_method = "refreshWidget"
view_id = 0x7f09009e
rv_reg = 8
scratch_reg = 1
"#,
    )
    .unwrap();
    let op = doc
            .ops
            .iter()
            .find(|op| matches!(op, DbpOp::RemoteviewsHide { scan_class, .. } if scan_class == "Lcom/x/Widget;"))
            .expect("remoteviews_hide op");
    match op {
        DbpOp::RemoteviewsHide {
            scan_class,
            scan_method,
            view_id,
            rv_reg,
            scratch_reg,
            ..
        } => {
            assert_eq!(scan_class, "Lcom/x/Widget;");
            assert_eq!(scan_method, "refreshWidget");
            assert_eq!(*view_id, 0x7f09009e);
            assert_eq!(*rv_reg, 8);
            assert_eq!(*scratch_reg, 1);
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn parse_resource_bool_op() {
    let doc: DbpDocument = toml::from_str(
        r#"
name = "resource-bool"
[[op]]
kind = "resource_bool"
partition = "product"
file = "app/Config.apk"
resource = "feature_enabled"
value = false
"#,
    )
    .unwrap();
    let op = doc
            .ops
            .iter()
            .find(|op| matches!(op, DbpOp::ResourceBool { resource, .. } if resource == "feature_enabled"))
            .expect("resource_bool op");
    match op {
        DbpOp::ResourceBool {
            partition,
            file,
            resource,
            value,
        } => {
            assert_eq!(partition, "product");
            assert_eq!(file, "app/Config.apk");
            assert_eq!(resource, "feature_enabled");
            assert!(!*value);
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn parse_text_replace_op() {
    let doc: DbpDocument = toml::from_str(
        r#"
name = "unlock-common"
[[op]]
kind = "text_replace"
partition = "system"
file = "system/build.prop"
from = "ro.config.zui.education=true\n"
to = "ro.product.countrycode=US\n##\n"
"#,
    )
    .unwrap();
    let op = doc
            .ops
            .iter()
            .find(|op| matches!(op, DbpOp::TextReplace { from, .. } if from == "ro.config.zui.education=true\n"))
            .expect("text_replace op");
    match op {
        DbpOp::TextReplace {
            partition,
            file,
            from,
            to,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/build.prop");
            assert_eq!(from.len(), to.len());
            assert_eq!(to, "ro.product.countrycode=US\n##\n");
        }
        _ => panic!("wrong variant"),
    }
}

#[test]
fn parse_binary_replace_op() {
    let doc: DbpDocument = toml::from_str(
        r#"
name = "t"
[[op]]
kind = "binary_replace"
partition = "system"
file = "system/lib64/x.so"
from = "e9 3f 40 f9 48 00 80 52 28 01 00 b9"
to = "e9 3f 40 f9 48 00 80 52 1f 20 03 d5"
expected = 2
"#,
    )
    .unwrap();
    match &doc.ops[0] {
        DbpOp::BinaryReplace {
            partition,
            file,
            from,
            to,
            expected,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/lib64/x.so");
            assert_eq!(from, "e9 3f 40 f9 48 00 80 52 28 01 00 b9");
            assert_eq!(to, "e9 3f 40 f9 48 00 80 52 1f 20 03 d5");
            assert_eq!(*expected, 2);
        }
        other => panic!("unexpected op: {other:?}"),
    }
}

#[test]
fn binary_replace_rejects_bad_shapes() {
    for (from, to, expected, message) in [
        ("aa bb", "cc", 1, "identical byte length"),
        ("a", "aa", 1, "even-length"),
        ("zz", "yy", 1, "non-hex"),
        ("aa", "bb", 0, "at least 1"),
    ] {
        let body = format!(
            r#"
name = "t"
[[op]]
kind = "binary_replace"
partition = "system"
file = "system/lib64/x.so"
from = "{from}"
to = "{to}"
expected = {expected}
"#
        );
        let f = write_temp_dbp(&body);
        let err = load_dbp(f.path()).unwrap_err().to_string();
        assert!(err.contains(message), "got: {err}");
    }
}

#[test]
fn binary_replace_requires_the_expected_count() {
    let mut bytes = b"xx\x41\x42yy\x41\x42zz".to_vec();
    assert!(apply_binary_replace(&mut bytes, "41 42", "43 44", 2).unwrap());
    assert_eq!(bytes, b"xx\x43\x44yy\x43\x44zz");

    let mut untouched = b"xx\x41\x42yy".to_vec();
    assert!(!apply_binary_replace(&mut untouched, "41 42", "43 44", 2).unwrap());
    assert_eq!(untouched, b"xx\x41\x42yy");
}

#[test]
fn text_replace_rewrites_first_match_only() {
    let mut bytes =
        b"a=1\nro.config.zui.education=true\nb=2\nro.config.zui.education=true\n".to_vec();
    let landed = patch_text_replacement(
        &mut bytes,
        b"ro.config.zui.education=true\n",
        b"ro.product.countrycode=US\n##\n",
        false,
    );

    assert_eq!(landed, 1);
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        "a=1\nro.product.countrycode=US\n##\nb=2\nro.config.zui.education=true\n"
    );
}

#[test]
fn text_replace_all_rewrites_every_match() {
    // Mirrors ZuiMemCleanerConfig.xml: the same size-preserving swap on
    // every occurrence, absorbing true->false (+1) into the trailing space.
    let line = |v: &str| {
        format!(
            "<Prop Name=\"zuimemory.use_quick_kill\" Value=\"{v}\"{}/>\n",
            if v == "true" { " " } else { "" }
        )
    };
    let mut bytes = format!("{}x=1\n{}{}", line("true"), line("true"), line("true")).into_bytes();
    let count = patch_text_replacement(
        &mut bytes,
        b"use_quick_kill\" Value=\"true\" />",
        b"use_quick_kill\" Value=\"false\"/>",
        true,
    );
    assert_eq!(count, 3);
    assert_eq!(
        String::from_utf8(bytes).unwrap(),
        format!("{}x=1\n{}{}", line("false"), line("false"), line("false"))
    );
}

#[test]
fn resource_bool_rewrites_named_arsc_value_only() {
    let mut arsc = synthetic_bool_arsc(&[("feature_enabled", true), ("feature_gate", true)]);

    assert!(patch_resources_arsc_bool(&mut arsc, "feature_gate", false).unwrap());
    assert_eq!(
        arsc_bool_value(&arsc, "feature_enabled").unwrap(),
        Some(true)
    );
    assert_eq!(arsc_bool_value(&arsc, "feature_gate").unwrap(), Some(false));
}

#[test]
fn encode_dimension_dp_packs_integer_dip() {
    // data = (dp << 8) | COMPLEX_UNIT_DIP; radix 23p0 (bits 4..8 = 0).
    assert_eq!(encode_dimension_dp(0).unwrap(), 0x0000_0001);
    assert_eq!(encode_dimension_dp(9).unwrap(), 0x0000_0901);
    assert_eq!(encode_dimension_dp(28).unwrap(), 0x0000_1c01);
    assert_eq!(encode_dimension_dp(0x00ff_ffff).unwrap(), 0xffff_ff01);
    assert!(encode_dimension_dp(-1).is_err());
    assert!(encode_dimension_dp(0x0100_0000).is_err());
}

#[test]
fn resource_dimen_rewrites_named_dimension_only() {
    // Two dimension entries; only the named one is rewritten to 9dp.
    let mut arsc = synthetic_value_arsc(&[
        ("pad_a", TYPE_DIMENSION, encode_dimension_dp(2).unwrap()),
        ("pad_b", TYPE_DIMENSION, encode_dimension_dp(4).unwrap()),
    ]);

    assert!(patch_resources_arsc_dimen(&mut arsc, "pad_b", 9).unwrap());
    assert_eq!(
        arsc_raw_value(&arsc, "pad_a").unwrap(),
        Some((TYPE_DIMENSION, encode_dimension_dp(2).unwrap()))
    );
    assert_eq!(
        arsc_raw_value(&arsc, "pad_b").unwrap(),
        Some((TYPE_DIMENSION, 0x0000_0901))
    );
}

#[test]
fn resource_dimen_rejects_wrong_value_type() {
    // Targeting a boolean entry as a dimension must be refused, not coerced.
    let mut arsc = synthetic_bool_arsc(&[("feature_gate", true)]);
    assert!(patch_resources_arsc_dimen(&mut arsc, "feature_gate", 9).is_err());
    // And the boolean stays intact.
    assert_eq!(arsc_bool_value(&arsc, "feature_gate").unwrap(), Some(true));
}

#[test]
fn resource_dimen_missing_resource_reports_not_found() {
    let mut arsc = synthetic_value_arsc(&[("pad_a", TYPE_DIMENSION, 0x0000_0201)]);
    assert!(!patch_resources_arsc_dimen(&mut arsc, "nope", 9).unwrap());
}

#[test]
fn referenced_partitions_dedups() {
    let doc: DbpDocument = toml::from_str(
        r#"
name = "t"
[[op]]
kind = "method_const_bool"
partition = "system"
file = "a"
class = "L;"
method = "m"
value = true
[[op]]
kind = "method_const_bool"
partition = "system"
file = "b"
class = "L;"
method = "m"
value = false
"#,
    )
    .unwrap();
    let parts = referenced_partitions([&doc]);
    assert_eq!(parts.len(), 1);
    assert!(parts.contains("system"));
}

/// A self-signed OTA certificate written to `dir/name`, plus its key.
fn write_test_ota_cert(dir: &Path, name: &str) -> dynobox_ota::OtaSigningKey {
    let pem = avbtool_rs::crypto::get_embedded_key("testkey_rsa2048").unwrap();
    let key = dynobox_ota::OtaSigningKey::from_bytes(pem.as_bytes()).unwrap();
    let cert = dynobox_ota::Certificate::self_signed(&key, "DynoBox OTA", 1_790_467_200).unwrap();
    std::fs::write(dir.join(name), cert.to_pem()).unwrap();
    key
}

#[test]
fn ota_cert_op_resolves_cert_relative_to_the_dbp() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("keys")).unwrap();
    write_test_ota_cert(&dir.path().join("keys"), "ota.crt");
    let dbp = dir.path().join("ota.dbp");
    std::fs::write(
        &dbp,
        r#"name = "ota"
[[op]]
kind = "ota_cert"
partition = "system"
file = "system/etc/security/otacerts.zip"
cert = "keys/ota.crt"
"#,
    )
    .unwrap();
    let doc = load_dbp(&dbp).unwrap();
    let DbpOp::OtaCert { cert, .. } = &doc.ops[0] else {
        panic!("expected ota_cert, got {:?}", doc.ops[0]);
    };
    assert_eq!(Path::new(cert), dir.path().join("keys").join("ota.crt"));

    // A missing or unparsable certificate fails at load time.
    std::fs::write(dir.path().join("keys/ota.crt"), b"not a certificate").unwrap();
    let err = format!("{:#}", load_dbp(&dbp).unwrap_err());
    assert!(err.contains("ota_cert `cert`"), "{err}");
    std::fs::remove_file(dir.path().join("keys/ota.crt")).unwrap();
    assert!(load_dbp(&dbp).is_err());
}

#[test]
fn ota_cert_replaces_the_stock_bundle_in_place() {
    let dir = tempfile::tempdir().unwrap();
    let key = write_test_ota_cert(dir.path(), "ota.crt");
    let stock = include_bytes!("../../dyno-ota/testdata/tb323-otacerts.zip");

    let mut bytes = stock.to_vec();
    replace_otacerts(&mut bytes, &dir.path().join("ota.crt")).unwrap();
    assert_eq!(bytes.len(), stock.len());
    let certs = dynobox_ota::otacerts::read_certificates(&bytes).unwrap();
    assert_eq!(certs.len(), 1);
    assert!(certs[0].matches_key(&key));

    // Re-running is idempotent.
    let again = bytes.clone();
    replace_otacerts(&mut bytes, &dir.path().join("ota.crt")).unwrap();
    assert_eq!(bytes, again);

    // Anything that is not a certificate bundle is left alone.
    let mut not_a_bundle = b"ro.build.version.security_patch=2026-08-05
"
    .to_vec();
    let before = not_a_bundle.clone();
    assert!(replace_otacerts(&mut not_a_bundle, &dir.path().join("ota.crt")).is_err());
    assert_eq!(not_a_bundle, before);
}

fn patches_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../patches")
}

/// The bundled `.dbp` set: each file's name and exact op count. Content
/// checks live in `bundled_dbp_files_parse`; this is the inventory that
/// keeps the per-file totals asserted in one place.
#[test]
fn bundled_dbp_files_inventory() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).expect("debloat-common.dbp");
    assert_eq!(dc.name, "debloat-common");
    assert_eq!(dc.ops.len(), 102);
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).expect("unlock-common.dbp");
    assert_eq!(uc.name, "unlock-common");
    assert_eq!(uc.ops.len(), 91);
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).expect("fix-common.dbp");
    assert_eq!(fc.name, "fix-common");
    assert_eq!(fc.ops.len(), 47);
    let wj = load_dbp(&patches_dir().join("debloat-wuji.dbp")).expect("debloat-wuji.dbp");
    assert_eq!(wj.name, "debloat-wuji");
    assert_eq!(wj.ops.len(), 5);
    let adb = load_dbp(&patches_dir().join("enable-adb-debug.dbp")).expect("enable-adb-debug.dbp");
    assert_eq!(adb.name, "enable-adb-debug");
    assert_eq!(adb.ops.len(), 3);
    let gl = load_dbp(&patches_dir().join("show-google-lens.dbp")).expect("show-google-lens.dbp");
    assert_eq!(gl.name, "show-google-lens");
    assert_eq!(gl.ops.len(), 3);
    let wj = load_dbp(&patches_dir().join("unlock-wuji.dbp")).expect("unlock-wuji.dbp");
    assert_eq!(wj.name, "unlock-wuji");
    assert_eq!(wj.ops.len(), 1);
    let fw = load_dbp(&patches_dir().join("fix-wuji.dbp")).expect("fix-wuji.dbp");
    assert_eq!(fw.name, "fix-wuji");
    assert_eq!(fw.ops.len(), 2);
}

/// The built-in data SIM is a non-embedded `LOCAL_SIM` on slot 1, so the
/// embedded-only gate in AOSP Settings does not hide it. Both the ZUI card
/// selector and the AOSP subscription repository must drop slot 1 while the
/// physical SIM in slot 0 keeps working. Set `DYNOBOX_ZUISETTINGS_APK` to the
/// pulled `com.android.settings` APK.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUISETTINGS_APK"]
fn bundled_debloat_builtin_sim_land_on_real_settings() {
    fn land(apk: &[u8], zip: &crate::zip_util::ZipLayout, op: &DbpOp) -> usize {
        let mut hits = 0usize;
        for entry in zip.entries.iter().filter(|entry| {
            entry.name.ends_with(".dex")
                && entry.compression_method == 0
                && !entry.uses_data_descriptor
                && !entry.is_zip64
                && entry.data_start + entry.compressed_size <= apk.len()
        }) {
            let mut dex = apk[entry.data_start..entry.data_start + entry.compressed_size].to_vec();
            if apply_one_op(&mut dex, op).unwrap() {
                hits += 1;
            }
        }
        hits
    }

    let apk_path = crate::test_fixtures::env("DYNOBOX_ZUISETTINGS_APK");
    let apk = std::fs::read(&apk_path).expect("read apk");
    let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let zui = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                if class == "Lcom/lenovo/settings/sim/DualCardPrefsFragment;"
                    && method == "initOptionList")
        })
        .expect("ZUI card selector op");
    let aosp = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                if class == "Lcom/android/settings/network/SubscriptionUtil;"
                    && method == "isSubscriptionVisible")
        })
        .expect("AOSP visibility op");

    assert_eq!(land(&apk, &zip, zui), 1, "ZUI card selector patch");
    assert_eq!(land(&apk, &zip, aosp), 1, "AOSP visibility patch");
}

/// The qsap QAPE service is killed with SIGSYS when its seccomp policy omits lseek; reuse a comment line to add it without growing the file.
#[test]
fn bundled_fix_common_qsap_seccomp_repair() {
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();

    let qsap = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::TextReplace { file, .. }
                if file == "etc/seccomp_policy/qsap_qapeservice.policy")
        })
        .expect("qsap seccomp text_replace");
    match qsap {
        DbpOp::TextReplace {
            partition,
            from,
            to,
            ..
        } => {
            assert_eq!(partition, "vendor");
            assert_eq!(from, "# added for atoll\n");
            assert_eq!(from.len(), to.len());
            assert!(to.starts_with("lseek: 1\n"));
        }
        other => panic!("unexpected qsap op: {other:?}"),
    }
}

/// The older vendor policy misses two file reads the newer HAL clients use and labels the camera status property as vendor_default_prop, which coredomains cannot set.
#[test]
fn bundled_fix_common_vendor_sepolicy_repairs() {
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();

    let cil: Vec<_> = fc
        .ops
        .iter()
        .filter(|op| {
            matches!(op, DbpOp::TextReplace { file, .. }
                if file == "etc/selinux/vendor_sepolicy.cil")
        })
        .collect();
    assert_eq!(cil.len(), 2);
    for op in cil {
        match op {
            DbpOp::TextReplace {
                partition,
                from,
                to,
                ..
            } => {
                assert_eq!(partition, "vendor");
                assert_eq!(from.len(), to.len(), "size-preserving CIL edit");
                assert!(to.starts_with("(allow "));
                assert!(to.contains(" ;"));
            }
            other => panic!("unexpected vendor CIL op: {other:?}"),
        }
    }

    let prop = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::TextReplace { file, .. }
                if file == "etc/selinux/vendor_property_contexts")
        })
        .expect("camera status property context");
    match prop {
        DbpOp::TextReplace {
            partition,
            from,
            to,
            ..
        } => {
            assert_eq!(partition, "vendor");
            assert_eq!(from.len(), to.len(), "size-preserving property edit");
            assert!(
                to.starts_with("vendor.lenovocamera.frontcamera.status u:object_r:system_prop:s0")
            );
        }
        other => panic!("unexpected camera property op: {other:?}"),
    }
}

/// SystemUI inserts into the absent UE provider and queries the absent uhealth provider; the two ops drop those calls.
#[test]
fn bundled_fix_common_systemui_provider_repairs() {
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();

    let ue = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodNop { class, method, .. }
                if class
                    == "Lcom/android/wm/shell/guide/FreeFormDataCollection$$ExternalSyntheticLambda0;"
                    && method == "run")
        })
        .expect("UE provider lambda nop");
    match ue {
        DbpOp::MethodNop {
            partition,
            file,
            proto,
            ..
        } => {
            assert_eq!(partition, "system_ext");
            assert_eq!(file, "priv-app/ZuiSystemUI/ZuiSystemUI.apk");
            assert_eq!(proto, "()V");
        }
        other => panic!("unexpected UE provider op: {other:?}"),
    }

    let aod = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                if class == "Lcom/android/systemui/aod/doze/view/LenovoViewClock$15;"
                    && method == "doInBackground")
        })
        .expect("AOD uhealth call patch");
    match aod {
        DbpOp::MethodCodePatch {
            partition,
            file,
            proto,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system_ext");
            assert_eq!(file, "priv-app/ZuiSystemUI/ZuiSystemUI.apk");
            assert_eq!(proto, "([Ljava/lang/Object;)Ljava/lang/Object;");
            assert_eq!(replacements.len(), 1);
            assert_eq!(replacements[0].from.len(), replacements[0].to.len());
            assert!(replacements[0].from.starts_with("6e 54 0f 04"));
        }
        other => panic!("unexpected AOD op: {other:?}"),
    }
}

/// The newer build's "Built-in Data SIM Card" OOBE page only advances through the TianXi
/// handoff, which needs `com.lenovo.xiaotian.trigger`; debloated builds dead-end
/// on it. The gate is pinned off at the one call site so SystemNavigationActivity
/// takes its TianXi-or-complete fallback and the page is skipped.
#[test]
fn bundled_debloat_skips_builtin_sim_page() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).expect("debloat-common.dbp");
    let op = dc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::InvokeConstBool { scan_class, .. }
                    if scan_class == "Lcom/zui/setupwizard/SystemNavigationActivity;"
            )
        })
        .expect("supportLight gate op");

    match op {
        DbpOp::InvokeConstBool {
            partition,
            file,
            scan_method,
            target_class,
            target_method,
            proto,
            value,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(
                file,
                "system/priv-app/ZUISetupWizardExtPRC/ZUISetupWizardExtPRC.apk"
            );
            assert_eq!(scan_method.as_deref(), Some("onClick"));
            assert_eq!(target_class, "Lcom/zui/setupwizard/ZuiUtils;");
            assert_eq!(target_method, "supportLight");
            assert_eq!(proto, "()Z");
            assert!(!*value, "supportLight must be forced off");
        }
        _ => panic!("wrong variant"),
    }
}

/// AOSP's `MultiSimSettingController.updatePrimarySubListAndGetChangeType`
/// keeps every non-opportunistic subscription in `mPrimarySubList` and then
/// hands its first entry to `setDefaultDataSubId`/`setDefaultVoiceSubId`/
/// `setDefaultSmsSubId`. The built-in data SIM is logical slot 1, so a boot
/// without a physical SIM makes it the default data subscription and data
/// keeps going to the dead SIM after a card is inserted in slot 0. Retarget
/// the list's first filter from `!isOpportunistic()` to `!getSimSlotIndex()`
/// so only slot 0 (the physical SIM) can ever be auto-selected; an empty list
/// makes `updateDefaultValue` write `-1`, which also clears a stale slot-1
/// default. The move-result is kept in the replacement because the invoke's
/// result is consumed.
#[test]
fn bundled_debloat_blocks_builtin_sim_as_default_data() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).expect("debloat-common.dbp");
    let op = dc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::MethodCodePatch { file, .. }
                    if file == "system/framework/telephony-common.jar"
            )
        })
        .expect("telephony default-data gate op");

    match op {
        DbpOp::MethodCodePatch {
            partition,
            class,
            method,
            proto,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(
                class,
                "Lcom/android/internal/telephony/MultiSimSettingController;"
            );
            assert_eq!(method, "$r8$lambda$4UrN2ZMe4T1KPCzRacrWAwrB38Q");
            assert_eq!(proto, "(Landroid/telephony/SubscriptionInfo;)Z");
            assert_eq!(replacements.len(), 1);
            assert_eq!(
                replacements[0].from,
                "6e 10 ${is_opportunistic:u16} 00 00 0a 00"
            );
            assert_eq!(
                replacements[0].to,
                "6e 10 ${get_sim_slot_index:u16} 00 00 0a 00"
            );
            assert_eq!(replacements[0].expected, 1);
        }
        other => panic!("unexpected default-data op: {other:?}"),
    }
}

/// The newer build moved the Bluetooth disconnect write out of `AudioHandler.handleMessage`
/// into `AudioService.handleBluetoothActiveDeviceChanged`, where a null active
/// device still forces `dlb_dap_state=1` and silently re-enables Dolby. The op
/// must nop exactly that `putInt` ({v7, v0, v3}); the connect branch passes the
/// recorded headset value in v8 and must stay.
#[test]
fn bundled_unlock_stops_bluetooth_dolby_re_enable() {
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).expect("unlock-common.dbp");
    let op = uc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::MethodCodePatch { method, .. }
                    if method == "handleBluetoothActiveDeviceChanged"
            )
        })
        .expect("Bluetooth Dolby op");

    match op {
        DbpOp::MethodCodePatch {
            partition,
            file,
            class,
            proto,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/framework/services.jar");
            assert_eq!(class, "Lcom/android/server/audio/AudioService;");
            assert_eq!(
                proto,
                "(Landroid/bluetooth/BluetoothDevice;Landroid/bluetooth/BluetoothDevice;Landroid/media/BluetoothProfileConnectionInfo;)V"
            );
            assert_eq!(replacements.len(), 1);
            assert_eq!(replacements[0].from, "71 30 ${put_int:u16} 07 03");
            assert_eq!(replacements[0].to, "00 00 00 00 00 00");
            assert_eq!(replacements[0].expected, 1);
        }
        other => panic!("unexpected Bluetooth Dolby op: {other:?}"),
    }

    let record = uc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::InvokeConstBool { scan_method, .. }
                    if scan_method.as_deref() == Some("recordDolbySwitchStatusWidthHeadSet")
            )
        })
        .expect("Dolby record op");
    match record {
        DbpOp::InvokeConstBool {
            target_method,
            value,
            ..
        } => {
            assert_eq!(target_method, "isHeadSetConnect$2");
            assert!(*value, "the tile must record the choice on the speaker");
        }
        other => panic!("unexpected Dolby record op: {other:?}"),
    }
}

/// The Game Assistant Dolby item still wrote dlb_dap_state/dolby_switch on
/// game enter and release. It now reads the real switch state for the tile and
/// skips both write blocks, so the user's OFF survives the game session.
#[test]
fn bundled_unlock_keeps_dolby_off_through_game_items() {
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).expect("unlock-common.dbp");

    let init = uc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/zui/game/service/sys/item/ItemDolbySoundEnhancement;"
                        && method == "initFromSavedState"
            )
        })
        .expect("game Dolby init op");
    match init {
        DbpOp::MethodCodePatch { replacements, .. } => {
            assert_eq!(replacements.len(), 3);
            assert_eq!(
                replacements[0].to,
                "71 10 ${is_dolby_switch_on:u16} 07 00 0a 00 12 11 00 00 00 00"
            );
        }
        other => panic!("unexpected game Dolby init op: {other:?}"),
    }

    let release = uc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/zui/game/service/sys/item/ItemDolbySoundEnhancement$release$1$1;"
                        && method == "invokeSuspend"
            )
        })
        .expect("game Dolby release op");
    match release {
        DbpOp::MethodCodePatch { replacements, .. } => {
            assert_eq!(replacements.len(), 1);
            assert!(replacements[0].to.starts_with("0c 02 28 29 00 00"));
        }
        other => panic!("unexpected game Dolby release op: {other:?}"),
    }
}

/// Long press power falls back to framework-res behavior 5 (assistant); on a
/// profile with no assistant app the key does nothing. Both the system_server
/// read and the Settings helper should fall back to 1 (power menu) only while
/// the setting is unset, so an explicit choice still wins.
#[test]
fn bundled_unlock_defaults_long_press_power_to_menu() {
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).expect("unlock-common.dbp");

    let pwm = uc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/android/server/policy/PhoneWindowManager;"
                        && method == "updateSettings"
            )
        })
        .expect("PhoneWindowManager power default op");
    match pwm {
        DbpOp::MethodCodePatch { replacements, .. } => {
            assert_eq!(replacements.len(), 1);
            assert!(replacements[0].from.ends_with("0a 07"));
            assert!(replacements[0].to.ends_with("12 17"));
        }
        other => panic!("unexpected power default op: {other:?}"),
    }

    let settings = uc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/android/settings/gestures/PowerMenuSettingsUtils;"
                        && method == "isLongPressPowerForAssistantEnabled"
            )
        })
        .expect("PowerMenuSettingsUtils default op");
    match settings {
        DbpOp::MethodCodePatch { replacements, .. } => {
            assert_eq!(replacements.len(), 1);
            assert!(replacements[0].from.ends_with("0a 02"));
            assert!(replacements[0].to.ends_with("12 12"));
        }
        other => panic!("unexpected Settings power default op: {other:?}"),
    }
}

/// The night power save's two restriction halves are neutralized: the
/// NIGHT_MODE broadcast and the smart/deep network pass. The Wi-Fi-only guard
/// is no longer used.
#[test]
fn bundled_fix_disables_night_power_save() {
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).expect("fix-common.dbp");
    for (method, proto) in [
        ("setBasicRestriction", "(Z)V"),
        ("doMoreRestrictions", "()V"),
    ] {
        let op = fc
            .ops
            .iter()
            .find(|op| {
                matches!(
                    op,
                    DbpOp::MethodNop { class, method: m, .. }
                        if class == "Lcom/zui/server/power/ZuiNightPowerSave;" && m == method
                )
            })
            .unwrap_or_else(|| panic!("night power save {method} no-op"));
        match op {
            DbpOp::MethodNop { proto: p, .. } => assert_eq!(p, proto),
            other => panic!("unexpected night power save op: {other:?}"),
        }
    }
}

/// The neutralized night pass also hides its Developer options row, so the
/// two switches cannot restore the alarm/job or network restrictions.
#[test]
fn bundled_debloat_hides_night_power_save_row() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).expect("debloat-common.dbp");
    let op = dc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::MethodConstInt { class, method, .. }
                    if class == "Lcom/android/settings/development/NightPowerSavePreferenceController;"
                        && method == "getAvailabilityStatus"
            )
        })
        .expect("night power save row hide");
    match op {
        DbpOp::MethodConstInt { proto, value, .. } => {
            assert_eq!(proto, "()I");
            assert_eq!(*value, 3);
        }
        other => panic!("unexpected night power save row op: {other:?}"),
    }
}

/// Game Assistant's property literal is renamed in both audio binaries, and
/// the r_submix HAL reports 4 ms instead of 21 ms for capture.
#[test]
fn bundled_fix_keeps_game_audio_fast_and_shortens_submix() {
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).expect("fix-common.dbp");
    let mut renamed = 0;
    let mut submix = false;
    for op in &fc.ops {
        match op {
            DbpOp::TextReplace { file, from, to, .. } if from == "sys.audio.game_name" => {
                assert_eq!(to, "sys.audio.game_namE");
                assert!(
                    file.ends_with("libaudiopolicymanagerdefault.so")
                        || file.ends_with("audioserver")
                );
                renamed += 1;
            }
            DbpOp::BinaryReplace {
                file,
                from,
                to,
                expected,
                ..
            } if file == "lib64/libaudioserviceexampleimpl.so" => {
                assert_eq!(from, "5f 24 03 d5 a0 02 80 52 c0 03 5f d6");
                assert_eq!(to, "5f 24 03 d5 80 00 80 52 c0 03 5f d6");
                assert_eq!(*expected, 1);
                submix = true;
            }
            _ => {}
        }
    }
    assert_eq!(renamed, 2);
    assert!(submix, "r_submix binary patch missing");
}

/// The newer build leaves `vendor.media.system.build_codename` empty, so the canoe guard in
/// `/vendor/bin/init.qti.media.sh` aborts and `vendor.netflix.bsp_rev` is never
/// set; without it Netflix reports L3 even though Widevine is L1. The fix makes
/// that single guard unconditional with a same-length replacement.
#[test]
fn bundled_fix_wuji_keeps_netflix_bsp_rev() {
    let fw = load_dbp(&patches_dir().join("fix-wuji.dbp")).expect("fix-wuji.dbp");
    assert_eq!(fw.ops.len(), 2);
    match &fw.ops[0] {
        DbpOp::TextReplace {
            partition,
            file,
            from,
            to,
            all,
        } => {
            assert_eq!(partition, "vendor");
            assert_eq!(file, "bin/init.qti.media.sh");
            assert_eq!(from.len(), to.len(), "size-preserving replacement");
            assert!(from.contains("$build_codename"), "guards on the empty prop");
            assert!(from.contains("-le \"16\""));
            assert!(
                !to.contains("$build_codename"),
                "guard must not read the prop"
            );
            assert!(to.contains("-le \"16\""));
            assert!(!*all, "the guard line occurs once per script");
        }
        other => panic!("unexpected fix-wuji op: {other:?}"),
    }
}

/// The hidden Developer options device-compatibility switch is the frontend
/// for the hidden edition toggle: surface it unconditionally so the PIF
/// preload can read `persist.sys.config.model_cust`.
#[test]
fn bundled_unlock_wuji_surfaces_model_switch() {
    let wj = load_dbp(&patches_dir().join("unlock-wuji.dbp")).expect("unlock-wuji.dbp");
    match &wj.ops[0] {
        DbpOp::MethodConstInt {
            partition,
            file,
            class,
            method,
            proto,
            value,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiSettings/ZuiSettings.apk");
            assert_eq!(
                class,
                "Lcom/lenovo/settings/development/ChangeModelNamePreferenceController;"
            );
            assert_eq!(method, "getAvailabilityStatus");
            assert_eq!(proto, "()I");
            assert_eq!(*value, 0);
        }
        other => panic!("unexpected unlock-wuji op: {other:?}"),
    }
}

/// The Messages patch drops the built-in data SIM from the subscription
/// list; the dialer's own copy of the remote-slot check (g1.c) falls back to
/// -1 when the property is empty, so flip that fallback to slot 1 in the three
/// methods that build the SIM picker and phone-account list.
#[test]
fn bundled_debloat_hides_iot_sim_from_dialer() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    for (method, proto, from) in [
        ("d", "(Landroid/content/Context;)Ljava/util/List;", "12 f5"),
        (
            "i",
            "(Ljava/lang/Integer;Landroid/content/Context;)Landroid/telecom/PhoneAccountHandle;",
            "12 f4",
        ),
        ("j", "(Landroid/content/Context;)Ljava/util/List;", "12 f4"),
    ] {
        let op = dc
            .ops
            .iter()
            .find(|op| {
                matches!(op, DbpOp::MethodCodePatch { class, method: m, .. }
                        if class == "Lg1/c;" && m == method)
            })
            .unwrap_or_else(|| panic!("missing dialer op for {method}"));
        match op {
            DbpOp::MethodCodePatch {
                file,
                proto: op_proto,
                replacements,
                ..
            } => {
                assert_eq!(file, "system/priv-app/ZuiDialer/ZuiDialer.apk");
                assert_eq!(op_proto, proto);
                assert_eq!(replacements.len(), 1);
                assert_eq!(replacements[0].from, from);
                // const/4 vX, -0x1 -> const/4 vX, 0x1 flips the literal
                // nibble (the register nibble is unchanged).
                assert_eq!(replacements[0].to.len(), from.len());
                assert_eq!(
                    replacements[0].to,
                    from.replace("f", "1"),
                    "only the literal nibble changes"
                );
            }
            other => panic!("unexpected dialer op: {other:?}"),
        }
    }
}

/// The newer build seeds the dashboard shortcut strip from AppListUtils.getSelectionForPanel,
/// whose PRC default is [WeChat, QQ] even when neither app is installed. Pin the
/// isRow() read there true so the ROW (empty) default is used instead.
#[test]
fn bundled_debloat_drops_default_wechat_qq_shortcuts() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let op = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::InvokeConstBool { target_method, .. }
                    if target_method == "isRow")
        })
        .expect("shortcut-default op");
    match op {
        DbpOp::InvokeConstBool {
            file,
            scan_class,
            scan_method,
            target_class,
            proto,
            value,
            site_index,
            ..
        } => {
            assert_eq!(file, "system/priv-app/ZuiGameHelper/ZuiGameHelper.apk");
            assert_eq!(scan_class, "Lcom/zui/game/service/util/AppListUtils;");
            assert_eq!(scan_method.as_deref(), Some("getSelectionForPanel"));
            assert_eq!(target_class, "Lcom/zui/game/service/di/Settings;");
            assert_eq!(proto, "()Z");
            assert!(*value);
            assert!(site_index.is_none());
        }
        other => panic!("unexpected shortcut op: {other:?}"),
    }
}

/// The newer build's keyguard clock date text is formatted from the clock-face pattern
/// through ICU getInstanceForSkeleton, which drops the literals ("11. 7.
/// 토요일"). Point getTextPattern at the description pattern so the text goes
/// through the same skeleton and Korean renders "11월 7일 토요일".
#[test]
fn bundled_fix_common_lockscreen_date_uses_description_pattern() {
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let op = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodConstString { method, .. }
                    if method == "getTextPattern")
        })
        .expect("lockscreen date pattern op");
    match op {
        DbpOp::MethodConstString {
            partition,
            file,
            class,
            method,
            proto,
            value,
        } => {
            assert_eq!(partition, "system_ext");
            assert_eq!(file, "priv-app/ZuiSystemUI/ZuiSystemUI.apk");
            assert_eq!(
                class,
                "Lcom/android/systemui/customization/clocks/DigitalDateFormatter;"
            );
            assert_eq!(method, "getTextPattern");
            assert_eq!(
                proto,
                "(Lcom/android/systemui/plugins/keyguard/ui/clocks/TimeFormatKind;)Ljava/lang/String;"
            );
            assert_eq!(value, "EEEE MMMM d");
        }
        other => panic!("unexpected lockscreen date op: {other:?}"),
    }
}

/// The newer build ships no theme overlay for `com.zui.mms`, so the theme engine falls back
/// to disabling whichever overlay is enabled on that target. A preinstalled
/// translation overlay is an immutable static RRO, `setEnabled` returns false,
/// and that false cancels the whole theme switch. The replacement keeps the
/// invoke and turns the `move-result` into `const/4 v5, #1` (two bytes), so a
/// failed disable no longer aborts the switch.
#[test]
fn bundled_fix_common_ignores_unremovable_theme_overlay() {
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let op = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/zui/server/ThemeService;"
                        && method == "enableThemeNeededOverlay")
        })
        .expect("theme overlay op");
    match op {
        DbpOp::MethodCodePatch {
            partition,
            file,
            proto,
            symbols,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/framework/services.jar");
            assert_eq!(proto, "(Ljava/lang/String;)Z");
            assert!(symbols.iter().any(|symbol| {
                matches!(symbol, DbpCodeSymbol::Method { name, class, method, proto }
                        if name == "set_enabled"
                            && class == "Landroid/content/om/IOverlayManager;"
                            && method == "setEnabled"
                            && proto == "(Ljava/lang/String;ZI)Z")
            }));
            assert_eq!(replacements.len(), 1);
            let replacement = &replacements[0];
            assert_eq!(
                replacement.from.split_whitespace().count(),
                replacement.to.split_whitespace().count(),
                "size-preserving replacement"
            );
            assert!(replacement.from.contains("${set_enabled:u16}"));
            assert!(replacement.from.ends_with("0a 05"), "move-result v5");
            assert!(
                replacement.to.ends_with("12 15"),
                "const/4 v5, #1 replaces the move-result"
            );
        }
        other => panic!("unexpected theme overlay op: {other:?}"),
    }
}

/// The never-activated built-in data SIM on slot 1 still counts as an active
/// subscription, and SystemUI's mobile pipeline shows one signal icon per
/// active subscription. Its icon filter drops models whose profileClass is 1,
/// so both SubscriptionInfo mappers feed the slot index into profileClass:
/// slot 0 (physical SIM) stays, slot 1 is dropped from the icon list.
#[test]
fn bundled_debloat_hides_iot_signal_icon() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    for class in [
        "Lcom/android/systemui/statusbar/pipeline/mobile/data/repository/prod/MobileConnectionsRepositoryImpl$subscriptions$1;",
        "Lcom/android/systemui/statusbar/pipeline/mobile/data/repository/prod/MobileConnectionsRepositoryKairosImpl$fetchSubscriptionModels$2;",
    ] {
        let op = dc
            .ops
            .iter()
            .find(|op| {
                matches!(op, DbpOp::MethodCodePatch { class: c, method, .. }
                        if c == class && method == "invokeSuspend")
            })
            .unwrap_or_else(|| panic!("missing signal-icon op for {class}"));
        match op {
            DbpOp::MethodCodePatch {
                file,
                proto,
                symbols,
                replacements,
                ..
            } => {
                assert_eq!(file, "priv-app/ZuiSystemUI/ZuiSystemUI.apk");
                assert_eq!(proto, "(Ljava/lang/Object;)Ljava/lang/Object;");
                let names: Vec<String> = symbols.iter().map(|s| format!("{s:?}")).collect();
                assert!(names.iter().any(|n| n.contains("get_profile_class")));
                assert!(names.iter().any(|n| n.contains("get_sim_slot_index")));
                assert_eq!(replacements.len(), 1);
                let r = &replacements[0];
                assert_eq!(
                    r.from.split_whitespace().count(),
                    r.to.split_whitespace().count(),
                    "size-preserving replacement"
                );
                assert!(r.from.contains("get_profile_class"));
                assert!(r.to.contains("get_sim_slot_index"));
            }
            other => panic!("unexpected signal-icon op: {other:?}"),
        }
    }
}

/// The GPP list is line based and size preserving, so the two missing global
/// builds replace the Qualcomm placeholder line and its format comment.
#[test]
fn bundled_unlock_adds_global_gpp_games() {
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let op = uc
        .ops
        .iter()
        .find(
            |op| matches!(op, DbpOp::TextReplace { file, .. } if file == "system/etc/gpp_app_list"),
        )
        .expect("gpp list op");
    match op {
        DbpOp::TextReplace {
            partition,
            from,
            to,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(from.len(), to.len(), "size-preserving replacement");
            assert!(from.contains("com.YourCompany.srgb"));
            assert!(to.contains("com.riotgames.league.wildrift"));
            assert!(to.contains("com.riotgames.league.teamfighttactics"));
            assert!(!to.contains("com.YourCompany.srgb"));
            for line in to.lines().filter(|l| !l.starts_with('#')) {
                assert_eq!(
                    line.trim_end(),
                    line,
                    "no trailing spaces on a package line"
                );
            }
        }
        other => panic!("unexpected gpp op: {other:?}"),
    }
}

/// Zui's two-line QS tile label pins breakStrategy to SIMPLE and breaks Korean
/// between syllables; raise it to HIGH_QUALITY on the tile label node.
#[test]
fn bundled_fix_common_sets_qs_label_break_strategy() {
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let op = fc
        .ops
        .iter()
        .find(|op| matches!(op, DbpOp::LayoutIntAttribute { attribute, .. } if attribute == "breakStrategy"))
        .expect("qs label break strategy op");
    match op {
        DbpOp::LayoutIntAttribute {
            partition,
            file,
            node_id,
            value,
            expected,
            ..
        } => {
            assert_eq!(partition, "system_ext");
            assert_eq!(file, "priv-app/ZuiSystemUI/ZuiSystemUI.apk");
            assert_eq!(*node_id, 0x7f0b0c6d);
            assert_eq!(*value, 1);
            assert_eq!(*expected, 2);
        }
        other => panic!("unexpected qs label op: {other:?}"),
    }
}

/// The antispam ops: offline-only smart SMS check, disabled call
/// classification switches and the forced-empty telecom mark gate.
#[test]
fn bundled_debloat_antispam_ops_shape() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();

    let offline = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::InvokeConstBool { scan_class, .. }
                    if scan_class.contains("SmsCheckThread"))
        })
        .expect("antispam offline op");
    match offline {
        DbpOp::InvokeConstBool {
            file,
            scan_method,
            target_class,
            target_method,
            proto,
            value,
            ..
        } => {
            assert_eq!(file, "system/priv-app/ZuiMessage/ZuiMessage.apk");
            assert_eq!(scan_method.as_deref(), Some("call"));
            assert_eq!(
                target_class,
                "Lcom/android/messaging/util/ConnectivityUtil;"
            );
            assert_eq!(target_method, "isNetworkAvailable");
            assert_eq!(proto, "(Landroid/content/Context;)Z");
            assert!(!*value, "smart check must always take the offline branch");
        }
        _ => unreachable!(),
    }

    for (method, proto) in [
        ("isAntiSmsModeEnabled", "(Landroid/content/Context;)Z"),
        ("setAntiSmsModeEnabled", "(Landroid/content/Context;Z)Z"),
    ] {
        let op = dc
            .ops
            .iter()
            .find(|op| matches!(op, DbpOp::MethodConstBool { method: m, .. } if m == method))
            .unwrap_or_else(|| panic!("missing smart mode op {method}"));
        match op {
            DbpOp::MethodConstBool {
                file,
                class,
                proto: p,
                value,
                ..
            } => {
                assert_eq!(file, "system/priv-app/ZuiMessage/ZuiMessage.apk");
                assert_eq!(
                    class,
                    "Lcom/android/messaging/zui/antispamsettings/AntiSpamModeUtils;"
                );
                assert_eq!(p, proto);
                assert!(!*value, "smart mode must stay off");
            }
            _ => unreachable!(),
        }
    }

    let tap_conn = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::NopInvoke { target_method, .. }
                    if target_method == "setAutoConnectionSwitch")
        })
        .expect("antispam tap auto-connection nop");
    match tap_conn {
        DbpOp::NopInvoke {
            file,
            scan_class,
            scan_method,
            target_class,
            proto,
            anchor_string,
            anchor_int,
            ..
        } => {
            assert_eq!(file, "system/priv-app/ZuiMessage/ZuiMessage.apk");
            assert!(scan_class.contains("ZuiAntiSpamSettingFragment"));
            assert_eq!(scan_method, "onPreferenceTreeClick");
            assert_eq!(target_class, "Ltmsdk/common/TMSDKContext;");
            assert_eq!(proto, "(Z)V");
            assert_eq!(anchor_string.as_deref(), Some("2"));
            assert!(anchor_int.is_none());
        }
        _ => unreachable!(),
    }

    for (class, method_name, set_enabled_class) in [
        (
            "Lcom/zui/callsettings/XCallsettingSwitchPerference;",
            "onAttachedToActivity",
            "Landroid/preference/Preference;",
        ),
        (
            "Lcom/zui/callsettings/appcompat/CallsettingSwitchPerferenceCompat;",
            "onAttached",
            "Landroidx/preference/Preference;",
        ),
    ] {
        let op = dc
            .ops
            .iter()
            .find(|op| matches!(op, DbpOp::MethodCodePatch { class: c, .. } if c == class))
            .unwrap_or_else(|| panic!("missing category switch patch for {class}"));
        match op {
            DbpOp::MethodCodePatch {
                file,
                method,
                proto,
                symbols,
                replacements,
                ..
            } => {
                assert_eq!(file, "system/priv-app/ZuiCallSettings/ZuiCallSettings.apk");
                assert_eq!(method, method_name);
                assert_eq!(proto, "()V");
                // The disabled-switch rewrite must call setEnabled on a
                // class the switch actually descends from, or class
                // verification fails when the screen opens.
                let set_enabled = symbols
                    .iter()
                    .find(|symbol| symbol.name() == "set_enabled")
                    .expect("set_enabled symbol");
                match set_enabled {
                    DbpCodeSymbol::Method {
                        class,
                        method,
                        proto,
                        ..
                    } => {
                        assert_eq!(class, set_enabled_class);
                        assert_eq!(method, "setEnabled");
                        assert_eq!(proto, "(Z)V");
                    }
                    _ => panic!("set_enabled must be a method symbol"),
                }
                assert_eq!(replacements.len(), 6, "six category switches");
                for r in replacements {
                    assert_eq!(r.expected, 1);
                    assert!(r.from.contains("${set_checked:u16}"));
                    assert!(r.to.contains("${set_enabled:u16}"));
                }
            }
            _ => unreachable!(),
        }
    }

    let marks = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodConstInt { class, .. }
                    if class.contains("ZuiTelephonyUtil$SettingsConfig"))
        })
        .expect("telecom mark gate");
    match marks {
        DbpOp::MethodConstInt {
            file,
            method,
            proto,
            value,
            ..
        } => {
            assert_eq!(file, "system/priv-app/ZuiTelecom/ZuiTelecom.apk");
            assert_eq!(method, "getAntiEnabledMarks");
            assert_eq!(proto, "()I");
            assert_eq!(*value, 0);
        }
        _ => unreachable!(),
    }
}

/// The Messages settings fragment resolves the two per-SIM "Advanced" rows
/// (advancedScreen1/2) and keeps only the generic row when the active
/// subscription count is at most one. getActiveSubscriptionCount() asks
/// SubscriptionManager for the raw count, which still includes the built-in
/// data SIM despite the remote-slot filter, so this one-SIM tablet keeps the
/// two dead per-SIM rows. Force the single-SIM branch.
#[test]
fn bundled_debloat_hides_duplicate_message_advanced_rows() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let op = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                if class
                    == "Lcom/android/messaging/ui/appsettings/ApplicationSettingsActivity$ApplicationSettingsFragment;"
                    && method == "onCreate")
        })
        .expect("Messages advanced-row op");
    match op {
        DbpOp::MethodCodePatch {
            file,
            proto,
            replacements,
            ..
        } => {
            assert_eq!(file, "system/priv-app/ZuiMessage/ZuiMessage.apk");
            assert_eq!(proto, "(Landroid/os/Bundle;)V");
            assert_eq!(replacements.len(), 1);
            assert_eq!(replacements[0].from, "36 24 20 00");
            assert_eq!(replacements[0].to, "00 00 00 00");
            assert_eq!(replacements[0].expected, 1);
        }
        other => panic!("unexpected Messages advanced-row op: {other:?}"),
    }
}

/// Land the antispam ops on the real APKs: the offline-only smart check
/// (`DYNOBOX_ZUIMESSAGE_APK`), the disabled category switches
/// (`DYNOBOX_ZUICALLSETTINGS_APK`) and the forced-empty telecom mark gate
/// (`DYNOBOX_ZUITELE_APK`). Each check is skipped when its env var is
/// unset; `DYNOBOX_ANTISPAM_DEX_OUT` optionally dumps the patched dexes.
#[test]
fn bundled_debloat_antispam_land_on_real_apks() {
    fn land(apk_path: &str, op: &DbpOp, dump_name: &str) -> usize {
        let apk = std::fs::read(apk_path).expect("read apk");
        let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
        let mut hits = 0usize;
        for e in zip.entries.iter().filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= apk.len()
        }) {
            let mut dex = apk[e.data_start..e.data_start + e.compressed_size].to_vec();
            if apply_one_op(&mut dex, op).unwrap() {
                hits += 1;
                if let Ok(dir) = std::env::var("DYNOBOX_ANTISPAM_DEX_OUT") {
                    crate::dex_util::recompute_dex_header_sums(&mut dex);
                    let _ = std::fs::write(std::path::Path::new(&dir).join(dump_name), &dex);
                }
            }
        }
        hits
    }

    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let offline = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::InvokeConstBool { scan_class, .. }
                    if scan_class.contains("SmsCheckThread"))
        })
        .expect("antispam offline op");
    let x_patch = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, .. }
                    if class == "Lcom/zui/callsettings/XCallsettingSwitchPerference;")
        })
        .expect("X switch patch");
    let compat_patch = dc
            .ops
            .iter()
            .find(|op| {
                matches!(op, DbpOp::MethodCodePatch { class, .. }
                    if class == "Lcom/zui/callsettings/appcompat/CallsettingSwitchPerferenceCompat;")
            })
            .expect("compat switch patch");
    let marks = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodConstInt { class, .. }
                    if class.contains("ZuiTelephonyUtil$SettingsConfig"))
        })
        .expect("telecom mark gate");
    let smart_reader = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodConstBool { method, .. }
                    if method == "isAntiSmsModeEnabled")
        })
        .expect("antispam smart mode reader");
    let smart_writer = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodConstBool { method, .. }
                    if method == "setAntiSmsModeEnabled")
        })
        .expect("antispam smart mode writer");
    let tap_conn = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::NopInvoke { target_method, .. }
                    if target_method == "setAutoConnectionSwitch")
        })
        .expect("antispam tap auto-connection nop");
    let advanced_row = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                if class
                    == "Lcom/android/messaging/ui/appsettings/ApplicationSettingsActivity$ApplicationSettingsFragment;"
                    && method == "onCreate")
        })
        .expect("Messages advanced-row op");

    if let Ok(p) = std::env::var("DYNOBOX_ZUIMESSAGE_APK") {
        assert_eq!(
            land(&p, offline, "AntiSpamModeUtils-SmsCheckThread.dex"),
            1,
            "smart check op should land once"
        );
        assert_eq!(
            land(&p, advanced_row, "ApplicationSettingsFragment-onCreate.dex"),
            1,
            "advanced-row removal op should land once"
        );
        assert_eq!(
            land(
                &p,
                smart_reader,
                "AntiSpamModeUtils-isAntiSmsModeEnabled.dex"
            ),
            1,
            "smart mode reader op should land once"
        );
        assert_eq!(
            land(
                &p,
                smart_writer,
                "AntiSpamModeUtils-setAntiSmsModeEnabled.dex"
            ),
            1,
            "smart mode writer op should land once"
        );
        assert_eq!(
            land(
                &p,
                tap_conn,
                "AntiSpamSettingFragment-onPreferenceTreeClick.dex"
            ),
            1,
            "tap auto-connection nop should land once"
        );
    }
    if let Ok(p) = std::env::var("DYNOBOX_ZUICALLSETTINGS_APK") {
        assert_eq!(
            land(&p, x_patch, "XCallsettingSwitchPerference.dex"),
            1,
            "X switch patch should land once"
        );
        assert_eq!(
            land(&p, compat_patch, "CallsettingSwitchPerferenceCompat.dex"),
            1,
            "compat switch patch should land once"
        );
    }
    if let Ok(p) = std::env::var("DYNOBOX_ZUITELE_APK") {
        assert_eq!(
            land(&p, marks, "ZuiTelephonyUtil-SettingsConfig.dex"),
            1,
            "telecom mark gate should land once"
        );
    }
}

#[test]
fn bundled_dbp_files_parse() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).expect("debloat-common.dbp");
    assert!(dc.ops.iter().any(|op| {
        matches!(
            op,
            DbpOp::MethodConstBool {
                class,
                method,
                value,
                ..
            } if class == "Lcom/zui/launcher/util/DataUtils;"
                && method == "b"
                && !value
        )
    }));
    assert!(dc.ops.iter().any(|op| {
        matches!(
            op,
            DbpOp::InvokeConstBool {
                scan_class,
                scan_method,
                target_class,
                target_method,
                site_index: Some(1),
                value,
                ..
            } if scan_class == "Lcom/android/launcher3/icons/BaseIconFactory;"
                && scan_method.as_deref() == Some("createBadgedIconBitmapZui")
                && target_class == "Lcom/android/launcher3/icons/GraphicsUtils;"
                && target_method == "isZuiRow"
                && !value
        )
    }));
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).expect("unlock-common.dbp");
    assert!(uc.ops.iter().any(|op| {
        matches!(
            op,
            DbpOp::InvokeConstBool {
                partition,
                file,
                scan_class,
                scan_method,
                target_class,
                target_method,
                value,
                ..
            } if partition == "system"
                && file == "system/priv-app/PenService/PenService.apk"
                && scan_class
                    == "Lcom/lenovo/pen/bt/ui/freewrite/language/LanguageActivity;"
                && scan_method.as_deref() == Some("updateUiByMode")
                && target_class == "Lcom/lenovo/pen/cap/util/SystemProps;"
                && target_method == "isPRC"
                && !value
        )
    }));
    let wu = uc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::TextReplace { file, from, .. }
                    if file == "system/build.prop"
                        && from == "ro.config.zui.education=true\n"
            )
        })
        .expect("unlock-common wifi build.prop op");
    match wu {
        DbpOp::TextReplace {
            partition,
            file,
            from,
            to,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/build.prop");
            assert_eq!(from, "ro.config.zui.education=true\n");
            assert_eq!(to, "ro.product.countrycode=US\n##\n");
            assert_eq!(from.len(), to.len());
        }
        _ => panic!("unlock-common wifi build.prop op must be a text_replace"),
    }
    let wu = uc
        .ops
        .iter()
        .find(|op| matches!(op, DbpOp::TextReplace { file, .. } if file == "system/bin/init"))
        .expect("unlock-common wifi init op");
    match wu {
        DbpOp::TextReplace {
            partition,
            file,
            from,
            to,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/bin/init");
            assert_eq!(from, "ro.product.countrycode");
            assert_eq!(to, "ro.product.countrycodE");
            assert_eq!(from.len(), to.len());
        }
        _ => panic!("unlock-common init op must neutralize Lenovo init country mapping"),
    }
    let wu = uc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::MethodConstString { class, method, .. }
                    if class == "Lcom/zui/translator/utils/MicrosoftApiKey;"
                        && method == "getCountryCode"
            )
        })
        .expect("unlock-common translator country-code op");
    match wu {
        DbpOp::MethodConstString {
            partition,
            file,
            class,
            method,
            proto,
            value,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(
                file,
                "system/priv-app/LeVoiceCaptionApp/LeVoiceCaptionApp.apk"
            );
            assert_eq!(class, "Lcom/zui/translator/utils/MicrosoftApiKey;");
            assert_eq!(method, "getCountryCode");
            assert_eq!(proto, "()Ljava/lang/String;");
            assert_eq!(value, "CN");
        }
        _ => panic!("unlock-common translator op must pin the country code"),
    }
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).expect("fix-common.dbp");
    let le = fc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::TextReplace { file, from, .. }
                    if file == "etc/build.prop"
                        && from
                            == "ro.bluetooth.leaudio.le_audio_connection_by_default=false\n"
            )
        })
        .expect("fix-common leaudio build.prop op");
    match le {
        DbpOp::TextReplace {
            partition,
            file,
            from,
            to,
            all,
        } => {
            assert_eq!(partition, "system_ext");
            assert_eq!(file, "etc/build.prop");
            assert_eq!(
                from,
                "ro.bluetooth.leaudio.le_audio_connection_by_default=false\n"
            );
            assert_eq!(
                to,
                "ro.bluetooth.leaudio.le_audio_connection_by_default=true\n\n"
            );
            assert!(!all);
            assert_eq!(from.len(), to.len());
        }
        _ => panic!("fix-common leaudio op must pin system_ext build.prop"),
    }
    let gs = uc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::MethodConstInt { class, method, .. }
                    if class
                        == "Lcom/lenovo/settings/applications/GoogleServicesPreferenceController;"
                        && method == "getAvailabilityStatus"
            )
        })
        .expect("unlock-common enable-google-services availability op");
    match gs {
        DbpOp::MethodConstInt {
            partition,
            file,
            class,
            method,
            proto,
            value,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiSettings/ZuiSettings.apk");
            assert_eq!(
                class,
                "Lcom/lenovo/settings/applications/GoogleServicesPreferenceController;"
            );
            assert_eq!(method, "getAvailabilityStatus");
            assert_eq!(proto, "()I");
            assert_eq!(*value, 0);
        }
        _ => panic!("unlock-common GoogleServices availability op must use method_const_int"),
    }
    let gs = uc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::InvokeConstBool { scan_method: Some(method), target_method, .. }
                    if method == "disableGmsApps" && target_method == "isPrcVersion"
            )
        })
        .expect("unlock-common disableGmsApps op");
    match gs {
        DbpOp::InvokeConstBool {
            partition,
            file,
            scan_class,
            scan_method,
            target_class,
            target_method,
            value,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/framework/services.jar");
            assert_eq!(scan_class, "Lcom/android/server/pm/PackageManagerService;");
            assert_eq!(scan_method.as_deref(), Some("disableGmsApps"));
            assert_eq!(
                target_class,
                "Lcom/android/server/pm/PackageManagerService;"
            );
            assert_eq!(target_method, "isPrcVersion");
            assert!(!*value);
        }
        _ => panic!("unlock-common disableGmsApps op must use invoke_const_bool"),
    }
    // The former setup-wizard ops are split across debloat-common (the
    // wizard/settings/LenovoID flows) and unlock-common (the CompleteLand
    // CCS gates); select them by shape so the loop validates the same ten.
    let setup_ops: Vec<&DbpOp> = dc
        .ops
        .iter()
        .chain(uc.ops.iter())
        .filter(|op| match op {
            DbpOp::InvokeConstBool {
                scan_class,
                scan_method,
                ..
            } => {
                scan_class.contains("ZuiUtils")
                    || scan_class.contains("CompleteLandActivity")
                    || (scan_class.contains("DeviceActivationForWifiActivity")
                        && scan_method.as_deref() == Some("startPrivacySettingsActivity"))
            }
            DbpOp::FieldConstBool { scan_class, .. } => {
                scan_class.contains("DeviceActivationForWifiActivity")
            }
            DbpOp::IntentActionBroadcast { .. } | DbpOp::MethodBroadcastFinish { .. } => true,
            DbpOp::MethodCodePatch { class, .. } => {
                class == "Lcom/zui/setupwizard/PrivacyAndSettingActivity;"
            }
            _ => false,
        })
        .collect();
    assert_eq!(setup_ops.len(), 10, "all ten setup-wizard ops must parse");
    let mut cloud_offline = false;
    let mut cloud_completed = false;
    let mut fixed_complete_on_create = false;
    let mut fixed_complete_on_enter_end = false;
    let mut forced_network_avail = false;
    let mut forced_non_commercial = false;
    let mut redirected_easysync = false;
    let mut skipped_lenovoid_entry = false;
    let mut user_experience_variants = 0usize;
    for op in setup_ops {
        match op {
            // The cloud/Lenovo-ID gate: both forced so
            // ZuiUtils.getCloudActivityAction returns null (step skipped).
            DbpOp::InvokeConstBool {
                scan_class,
                scan_method,
                target_method,
                value,
                ..
            } if scan_class.contains("ZuiUtils") => {
                assert_eq!(
                    op.file(),
                    "system/priv-app/ZUISetupWizardExtPRC/ZUISetupWizardExtPRC.apk"
                );
                assert_eq!(scan_method.as_deref(), Some("getCloudActivityAction"));
                match target_method.as_str() {
                    "isOnline" => {
                        assert!(!*value, "must force isOnline -> false");
                        cloud_offline = true;
                    }
                    "isCloudRestoreCompleted" => {
                        assert!(*value, "must force isCloudRestoreCompleted -> true");
                        cloud_completed = true;
                    }
                    other => panic!("unexpected ZuiUtils target {other}"),
                }
            }
            // Complete screen: keep btn_next visible when the debloated
            // Vantage widget has no rectangle to animate toward.
            DbpOp::InvokeConstBool {
                scan_class,
                scan_method,
                target_class,
                target_method,
                proto,
                value,
                ..
            } if scan_class == "Lcom/zui/setupwizard/CompleteLandActivity;" => {
                assert_eq!(
                    op.file(),
                    "system/priv-app/ZUISetupWizardExtPRC/ZUISetupWizardExtPRC.apk"
                );
                assert_eq!(target_class, "Lcom/zui/setupwizard/common/AppHelper;");
                assert_eq!(target_method, "isSupportCCS");
                assert_eq!(proto, "()Z");
                assert!(
                    *value,
                    "complete-screen gate must force isSupportCCS -> true"
                );
                match scan_method.as_deref() {
                    Some("onCreate") => fixed_complete_on_create = true,
                    Some("onEnterEnd") => fixed_complete_on_enter_end = true,
                    other => panic!("unexpected complete-screen lifecycle gate {other:?}"),
                }
            }
            // Wi-Fi activation: force the network gate true so Next / Set up
            // later always take the Lenovo ID branch when combined with
            // isPrcCommercial -> false.
            DbpOp::FieldConstBool {
                scan_class,
                scan_method,
                target_class,
                target_field,
                value,
                ..
            } => {
                assert_eq!(op.file(), "system/priv-app/ZuiSettings/ZuiSettings.apk");
                assert_eq!(
                    scan_class,
                    "Lcom/lenovo/settings/wifi/DeviceActivationForWifiActivity;"
                );
                assert_eq!(scan_method.as_deref(), Some("startPrivacySettingsActivity"));
                assert_eq!(
                    target_class,
                    "Lcom/lenovo/settings/wifi/DeviceActivationForWifiActivity;"
                );
                assert_eq!(target_field, "isNetworkAvail");
                assert!(*value, "network gate must force isNetworkAvail -> true");
                forced_network_avail = true;
            }
            DbpOp::InvokeConstBool {
                scan_class,
                scan_method,
                target_class,
                target_method,
                value,
                ..
            } if scan_class.contains("DeviceActivationForWifiActivity") => {
                assert_eq!(op.file(), "system/priv-app/ZuiSettings/ZuiSettings.apk");
                assert_eq!(scan_method.as_deref(), Some("startPrivacySettingsActivity"));
                assert_eq!(
                    target_class,
                    "Lcom/lenovo/settings/wifi/DeviceActivationForWifiActivity;"
                );
                assert_eq!(target_method, "isPrcCommercial");
                assert!(!*value, "must force isPrcCommercial -> false");
                forced_non_commercial = true;
            }
            // Post-login EasySync launches become CLOUD_SKIP broadcasts.
            DbpOp::IntentActionBroadcast {
                from_action,
                to_action,
                ..
            } => {
                assert_eq!(op.file(), "system/priv-app/LenovoID/LenovoID.apk");
                assert_eq!(
                    from_action,
                    "com.zui.cloudservice.intent.action.GUIDE_DATA_RESTORE_FROM_PRIVACY"
                );
                assert_eq!(to_action, "com.zui.setupwizard.action.CLOUD_SKIP");
                redirected_easysync = true;
            }
            // Skip the Lenovo ID entry Activity before it draws.
            DbpOp::MethodBroadcastFinish {
                class,
                method,
                proto,
                super_class,
                action,
                ..
            } => {
                assert_eq!(op.file(), "system/priv-app/LenovoID/LenovoID.apk");
                assert_eq!(class, "Lcom/lenovo/lsf/lenovoid/ui/PsLoginWizardActivity;");
                assert_eq!(method, "onCreate");
                assert_eq!(proto, "(Landroid/os/Bundle;)V");
                assert_eq!(
                    super_class,
                    "Lcom/lenovo/lsf/lenovoid/ui/BaseWizardActivity;"
                );
                assert_eq!(action, "com.zui.setupwizard.action.CLOUD_SKIP");
                skipped_lenovoid_entry = true;
            }
            DbpOp::MethodCodePatch {
                class,
                method,
                proto,
                replacements,
                ..
            } => {
                assert_eq!(class, "Lcom/zui/setupwizard/PrivacyAndSettingActivity;");
                assert_eq!(method, "initView");
                assert_eq!(proto, "()V");
                assert_eq!(replacements.len(), 1);
                user_experience_variants += 1;
            }
            _ => panic!("unexpected op in the merged setup-wizard set"),
        }
    }
    assert!(
        cloud_offline
            && cloud_completed
            && fixed_complete_on_create
            && fixed_complete_on_enter_end
            && forced_network_avail
            && forced_non_commercial
            && redirected_easysync
            && skipped_lenovoid_entry
            && user_experience_variants == 2,
        "all ten setup-wizard ops must parse"
    );
    let gl = load_dbp(&patches_dir().join("show-google-lens.dbp")).expect("show-google-lens.dbp");
    let gl_dimen = gl
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::ResourceDimen { resource, .. }
                    if resource == "google_lens_button_padding")
        })
        .expect("show-google-lens resource_dimen op");
    match gl_dimen {
        DbpOp::ResourceDimen {
            file, resource, dp, ..
        } => {
            assert_eq!(file, "system/priv-app/ZuiCamera/ZuiCamera.apk");
            assert_eq!(resource, "google_lens_button_padding");
            assert_eq!(*dp, 9);
        }
        _ => panic!("show-google-lens dimen op must be resource_dimen"),
    }
    let gl_dex = gl
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::InvokeConstBool { scan_class, .. }
                    if scan_class == "Lcom/zui/camera/module/capture/CaptureModule;")
        })
        .expect("show-google-lens CaptureModule op");
    match gl_dex {
        DbpOp::InvokeConstBool {
            scan_class,
            scan_method,
            target_class,
            target_method,
            value,
            ..
        } => {
            assert_eq!(scan_class, "Lcom/zui/camera/module/capture/CaptureModule;");
            assert_eq!(scan_method.as_deref(), Some("getUISpec"));
            assert_eq!(target_class, "Lcom/zui/camera/developer/common/ApiHelper;");
            assert_eq!(target_method, "isRow");
            assert!(*value);
        }
        _ => panic!("show-google-lens must use invoke_const_bool"),
    }
    // The former debloat-settings ops live in debloat-common (the ZuiSettings
    // hides/suggestion flow) and unlock-common (the battery-health gate and
    // the accounts entry); select them by shape.
    let settings_ops: Vec<&DbpOp> = dc
        .ops
        .iter()
        .chain(uc.ops.iter())
        .filter(|op| match op {
            DbpOp::MethodConstInt { class, .. } => {
                class.contains("TopLevelLenovoAccountPreferenceController")
                    || class.contains("TopLevelAccountEntryPreferenceController")
            }
            DbpOp::PreferenceControllerHide { .. } => true,
            DbpOp::MethodConstBool { class, .. } => {
                class == "Lcom/lenovo/settings/battery/ZuiChargingOptimization;"
                    || class == "Lcom/lenovo/settings/suggestion/UserExperienceSuggestionActivity;"
            }
            DbpOp::MethodCodePatch { class, .. } => {
                class == "Lcom/lenovo/settings/suggestion/UserExperienceSuggestionActivity;"
            }
            DbpOp::MethodCodeRedirect { class, .. } => {
                class == "Lcom/lenovo/settings/privacy/UserExperienceSwitchController;"
                    || class == "Lcom/lenovo/settings/sim/NetworkAccelerationController;"
            }
            DbpOp::InvokeConstBool { scan_class, .. } => {
                scan_class.contains("LenovoServicePreferenceController")
            }
            DbpOp::ResourceBool { resource, .. } => resource == "is_prc",
            _ => false,
        })
        .collect();
    assert_eq!(settings_ops.len(), 11, "all eleven settings ops must parse");
    let mut hide = false;
    let mut show = false;
    let mut hide_user_experience = false;
    let mut hotline_prc = false;
    let mut hotline_row = false;
    let mut suggestion_complete = false;
    let mut suggestion_finished = false;
    let mut search_deindex_variants = 0usize;
    let mut hide_pen_market_footer = false;
    let mut battery_health_gate = false;
    for op in settings_ops {
        match op {
            DbpOp::MethodConstInt {
                file,
                class,
                method,
                proto,
                value,
                ..
            } => {
                assert_eq!(file, "system/priv-app/ZuiSettings/ZuiSettings.apk");
                assert_eq!(method, "getAvailabilityStatus");
                assert_eq!(proto, "()I");
                if class.contains("TopLevelLenovoAccountPreferenceController") && *value == 3 {
                    hide = true;
                }
                if class.contains("TopLevelAccountEntryPreferenceController") && *value == 0 {
                    show = true;
                }
            }
            DbpOp::PreferenceControllerHide {
                file,
                class,
                preference_key,
                preference_field,
                ..
            } => {
                assert_eq!(file, "system/priv-app/ZuiSettings/ZuiSettings.apk");
                assert_eq!(
                    class,
                    "Lcom/lenovo/settings/privacy/UserExperienceSwitchController;"
                );
                assert_eq!(preference_key, "user_experience");
                assert_eq!(preference_field, "mUserExperience");
                hide_user_experience = true;
            }
            DbpOp::InvokeConstBool {
                scan_class,
                target_method,
                value,
                ..
            } => {
                assert!(scan_class.contains("LenovoServicePreferenceController"));
                if target_method == "isPrcVersion" && !*value {
                    hotline_prc = true;
                }
                if target_method == "isRowVersion" && *value {
                    hotline_row = true;
                }
            }
            DbpOp::MethodConstBool {
                class,
                method,
                proto,
                value,
                ..
            } => {
                if class == "Lcom/lenovo/settings/battery/ZuiChargingOptimization;" {
                    // Charging optimization: always show battery health/cycles.
                    assert_eq!(method, "isSupportBatteryHealthAndCycles");
                    assert_eq!(proto, "()Z");
                    assert!(*value);
                    battery_health_gate = true;
                } else {
                    assert_eq!(
                        class,
                        "Lcom/lenovo/settings/suggestion/UserExperienceSuggestionActivity;"
                    );
                    assert_eq!(method, "isSuggestionComplete");
                    assert_eq!(proto, "(Landroid/content/Context;)Z");
                    assert!(*value);
                    suggestion_complete = true;
                }
            }
            DbpOp::MethodCodePatch {
                class,
                method,
                proto,
                replacements,
                ..
            } => {
                assert_eq!(
                    class,
                    "Lcom/lenovo/settings/suggestion/UserExperienceSuggestionActivity;"
                );
                assert_eq!(method, "onCreate");
                assert_eq!(proto, "(Landroid/os/Bundle;)V");
                assert_eq!(replacements.len(), 1);
                suggestion_finished = true;
            }
            DbpOp::MethodCodeRedirect {
                class,
                method,
                proto,
                donor_class,
                donor_method,
                donor_proto,
                ..
            } => {
                assert_eq!(method, "getAvailabilityStatus");
                assert_eq!(proto, "()I");
                assert_eq!(donor_proto, "()I");
                if class == "Lcom/lenovo/settings/privacy/UserExperienceSwitchController;" {
                    assert!(
                        (donor_class
                            == "Lcom/lenovo/settings/widget/UnsupportedPreferenceController;"
                            && donor_method == "getAvailabilityStatus")
                            || (donor_class
                                == "Lcom/google/android/material/sidesheet/SideSheetDialog;"
                                && donor_method == "getStateOnStart")
                    );
                    search_deindex_variants += 1;
                } else if class == "Lcom/lenovo/settings/sim/NetworkAccelerationController;" {
                    assert_eq!(
                        donor_class,
                        "Lcom/lenovo/settings/widget/UnsupportedPreferenceController;"
                    );
                    assert_eq!(donor_method, "getAvailabilityStatus");
                } else {
                    panic!("unexpected redirect target in the merged settings ops: {class}");
                }
            }
            DbpOp::ResourceBool {
                file,
                resource,
                value,
                ..
            } => {
                assert_eq!(file, "system/priv-app/PenService/PenService.apk");
                assert_eq!(resource, "is_prc");
                assert!(!*value, "must hide the pen-settings market footer");
                hide_pen_market_footer = true;
            }
            _ => panic!("unexpected op in the merged settings ops"),
        }
    }
    assert!(hide, "must hide the LeCloud tile (-> 3)");
    assert!(show, "must show the Accounts & sync entry (-> 0)");
    assert!(
        hide_user_experience,
        "must hide the orphaned User Experience preference through its controller"
    );
    assert!(
        hotline_prc && hotline_row,
        "must flip the hotline region gate to ROW (isPrcVersion->false, isRowVersion->true)"
    );
    assert!(
        suggestion_complete && suggestion_finished && search_deindex_variants == 2,
        "must suppress, harden, and deindex the User Experience suggestion"
    );
    assert!(
        hide_pen_market_footer,
        "must hide the pen-settings Pen apps zone footer (is_prc -> false)"
    );
    assert!(
        battery_health_gate,
        "must force the Charging optimization battery health/cycles gate open"
    );

    let qk = uc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::TextReplace { file, .. }
                    if file == "system/etc/ZuiMemCleanerConfig.xml")
        })
        .expect("unlock-common quick-kill op");
    match qk {
        DbpOp::TextReplace {
            file,
            from,
            to,
            all,
            ..
        } => {
            assert_eq!(file, "system/etc/ZuiMemCleanerConfig.xml");
            assert_eq!(from, "use_quick_kill\" Value=\"true\" />");
            assert_eq!(to, "use_quick_kill\" Value=\"false\"/>");
            assert_eq!(from.len(), to.len(), "must stay size-preserving");
            assert!(*all, "must replace every occurrence");
        }
        _ => panic!("unlock-common quick-kill must use a text_replace op"),
    }

    // The merged security patch (former antivirus / permission-manager /
    // url-security / app-recommendation patches) lives in debloat-common,
    // with the autorun/relative-start ops moved to unlock-common.
    let security_ops: Vec<&DbpOp> = dc
        .ops
        .iter()
        .chain(uc.ops.iter())
        .filter(|op| match op {
            DbpOp::MethodNop { class, .. } => {
                class.contains("AntiVirusInterface") || class.contains("InstallInstallingExtra")
            }
            DbpOp::InvokeConstInt { scan_class, .. } => {
                scan_class.contains("PackageInstallerActivityExtra")
            }
            DbpOp::InvokeConstBool { scan_class, .. } => {
                scan_class.contains("ZuiEmergencyDashboardFragment")
                    || scan_class.contains("AppPermissionPreferenceController")
            }
            DbpOp::ForceViewGone { scan_class, .. } => {
                scan_class.contains("MainNavigationActivity")
            }
            DbpOp::TextReplace { file, from, .. } => {
                file == "system/build.prop" && from == "ro.zui.software.safeurl=true"
            }
            DbpOp::NopInvoke { scan_class, .. } => {
                scan_class.contains("PhoneMainViewModel")
                    || scan_class.contains("AutoRunPkgReceiver")
            }
            DbpOp::MethodConstInt { class, .. } => {
                class.contains("KillVirusPreferenceController")
                    || class.contains("AppInstallationGuardPreferenceController")
            }
            DbpOp::LayoutCollapse { file, .. } | DbpOp::LayoutBackground { file, .. } => {
                file == "system/priv-app/ZuiSecurity/ZuiSecurity.apk"
            }
            DbpOp::MethodCodePatch { class, .. } => {
                class.contains("SmartOptimizationActivity")
                    || class.contains("AutoRunDataUtils")
                    || class.contains("ZuiSecurityServiceBinder")
                    || class == "Lcom/zui/safecenter/ui/MainNavigationActivity;"
            }
            _ => false,
        })
        .collect();
    assert_eq!(security_ops.len(), 20, "all twenty security ops must parse");
    let mut av_nops = 0usize; // AntiVirusInterface hub method_nops
    let mut got_getrecommendapp_nop = false;
    let mut got_install_scan = false; // invoke_const_int getInt -> 0
    let mut got_apprec_hide = false; // isRowVersion in ZuiEmergencyDashboardFragment.onCreate
    let mut got_perm_route = false; // isRowVersion in AppPermissionPreferenceController
    let mut got_perm_viewgone = false;
    let mut got_axml_collapse = false;
    let mut got_url_security = false;
    let mut got_virus_click_kill = false;
    let mut got_selection_nop = false;
    let mut got_autorun_default_on = false;
    let mut got_relative_default_on = false;
    let mut nop_invokes = 0usize;
    let mut const_int_hides = 0usize;
    for op in security_ops {
        match op {
            DbpOp::MethodNop {
                class,
                method,
                proto,
                ..
            } => {
                assert!(
                    proto.ends_with(")V"),
                    "method_nop must target a void method"
                );
                if class.contains("AntiVirusInterface") {
                    av_nops += 1;
                } else if method == "getRecommendApp" {
                    assert!(class.contains("InstallInstallingExtra"));
                    got_getrecommendapp_nop = true;
                } else {
                    panic!("unexpected method_nop target {class}->{method}");
                }
            }
            DbpOp::InvokeConstInt {
                file,
                scan_class,
                target_class,
                target_method,
                value,
                ..
            } => {
                assert_eq!(
                    file,
                    "system/priv-app/ZuiPackageInstaller/ZuiPackageInstaller.apk"
                );
                assert!(scan_class.contains("PackageInstallerActivityExtra"));
                assert_eq!(target_class, "Landroid/provider/Settings$Global;");
                assert_eq!(target_method, "getInt");
                assert_eq!(*value, 0, "force safeInstallEnable -> false");
                got_install_scan = true;
            }
            DbpOp::InvokeConstBool {
                scan_class,
                scan_method,
                target_method,
                value,
                ..
            } => {
                assert_eq!(target_method, "isRowVersion");
                assert!(*value);
                if scan_class.contains("ZuiEmergencyDashboardFragment") {
                    assert_eq!(scan_method.as_deref(), Some("onCreate"));
                    got_apprec_hide = true;
                } else if scan_class.contains("AppPermissionPreferenceController") {
                    got_perm_route = true;
                } else {
                    panic!("unexpected invoke_const_bool scan_class {scan_class}");
                }
            }
            DbpOp::ForceViewGone {
                scan_class,
                view_ids,
                ..
            } => {
                assert!(scan_class.contains("MainNavigationActivity"));
                // Old and current resource-ID generations coexist; each
                // build lands exactly one variant.
                assert!(
                    view_ids == &vec![0x7f0903f1, 0x7f090406]
                        || view_ids == &vec![0x7f0903fe, 0x7f090413]
                );
                got_perm_viewgone = true;
            }
            DbpOp::TextReplace { file, from, to, .. } => {
                assert_eq!(file, "system/build.prop");
                assert_eq!(from, "ro.zui.software.safeurl=true");
                assert_eq!(from.len(), to.len(), "must stay size-preserving");
                got_url_security = true;
            }
            DbpOp::NopInvoke {
                scan_class,
                target_method,
                anchor_int,
                ..
            } => {
                if scan_class.contains("PhoneMainViewModel") {
                    assert_eq!(target_method, "add");
                    // Antivirus card.
                    assert_eq!(*anchor_int, Some(0x7f12003a));
                } else {
                    // Autorun: app updates must not rewrite the stored state.
                    assert!(scan_class.contains("AutoRunPkgReceiver"));
                    assert_eq!(target_method, "updateEntryIntoDb");
                }
                nop_invokes += 1;
            }
            DbpOp::MethodConstInt { method, value, .. } => {
                assert_eq!(method, "getAvailabilityStatus");
                assert_eq!(*value, 3);
                const_int_hides += 1;
            }
            DbpOp::LayoutCollapse {
                file,
                node_id,
                expected,
                ..
            } => {
                // Smart Optimization virus card across screen variants.
                assert_eq!(file, "system/priv-app/ZuiSecurity/ZuiSecurity.apk");
                assert_eq!(*node_id, 0x7f090404);
                assert_eq!(*expected, 6);
                got_axml_collapse = true;
            }
            DbpOp::LayoutBackground {
                file,
                node_id,
                drawable,
                expected,
                ..
            } => {
                // Rounded card closure next to the hidden permission row.
                assert_eq!(file, "system/priv-app/ZuiSecurity/ZuiSecurity.apk");
                assert!(*node_id == 0x7f090401 && *drawable == 0x7f0804ab);
                assert_eq!(*expected, 2);
            }
            DbpOp::MethodCodePatch {
                class,
                method,
                proto,
                replacements,
                ..
            } => {
                if class.contains("SmartOptimizationActivity") {
                    // Smart Optimization virus-card click kill only (hiding
                    // needs new code that does not fit size-preserving ops).
                    // Pool refs are symbol-resolved so index shifts between
                    // builds do not break the site.
                    assert_eq!(method, "initView");
                    assert_eq!(proto, "()V");
                    assert_eq!(replacements.len(), 1);
                    assert_eq!(
                        replacements[0].from,
                        "54 60 ${virus_row:u16} 6e 20 ${row_click:u16} 60 00"
                    );
                    assert_eq!(
                        replacements[0].to,
                        "54 60 ${virus_row:u16} 00 00 00 00 00 00"
                    );
                    assert_eq!(replacements[0].expected, 1);
                    got_virus_click_kill = true;
                } else if class.contains("AutoRunDataUtils") {
                    // New installs seed the autorun row as enabled.
                    assert_eq!(method, "appInfoConvertToAutoRunItem");
                    assert_eq!(
                        proto,
                        "(Lcom/lenovo/performance/autorun/beans/AppInfo;)Lcom/lenovo/performance/autorun/AutoRunItem;"
                    );
                    assert_eq!(replacements.len(), 1);
                    assert_eq!(replacements[0].from, "12 02");
                    assert_eq!(replacements[0].to, "12 12");
                    assert_eq!(replacements[0].expected, 1);
                    got_autorun_default_on = true;
                } else if class.contains("ZuiSecurityServiceBinder") {
                    // Relative starts default to allowed in the framework.
                    assert_eq!(method, "getRelativeAppStatus");
                    assert_eq!(proto, "(Ljava/lang/String;Ljava/lang/String;)I");
                    assert_eq!(replacements.len(), 1);
                    assert_eq!(replacements[0].from, "12 00");
                    assert_eq!(replacements[0].to, "12 10");
                    assert_eq!(replacements[0].expected, 1);
                    got_relative_default_on = true;
                } else {
                    // Click-time selection nop: MainNavigationActivity
                    // onClick -> setSelectedView (symbol-resolved).
                    assert_eq!(class, "Lcom/zui/safecenter/ui/MainNavigationActivity;");
                    assert_eq!(method, "onClick");
                    assert_eq!(proto, "(Landroid/view/View;)V");
                    assert_eq!(replacements.len(), 1);
                    assert_eq!(replacements[0].from, "70 20 ${set_selected_view:u16} 02 00");
                    assert_eq!(replacements[0].to, "00 00 00 00 00 00");
                    assert_eq!(replacements[0].expected, 1);
                    got_selection_nop = true;
                }
            }
            _ => panic!("unexpected op kind in the merged security ops"),
        }
    }
    assert_eq!(av_nops, 3, "3 AntiVirusInterface hub method_nops");
    assert_eq!(
        nop_invokes, 2,
        "antivirus card nop + autorun update-preserve nop"
    );
    assert_eq!(const_int_hides, 2, "KillVirus + AppInstallationGuard -> 2");
    assert!(
        got_getrecommendapp_nop
            && got_install_scan
            && got_apprec_hide
            && got_perm_route
            && got_perm_viewgone
            && got_url_security
            && got_virus_click_kill
            && got_selection_nop
            && got_autorun_default_on
            && got_relative_default_on
            && got_axml_collapse,
        "all new/key merged security ops must be present"
    );

    // The former enable-circle-to-search ops now live in unlock-common.
    let cts_ops: Vec<&DbpOp> = uc
        .ops
        .iter()
        .filter(|op| match op {
            DbpOp::InvokeConstBool {
                scan_class,
                scan_method,
                ..
            } => {
                scan_class.contains("AssistManager")
                    || scan_method.as_deref() == Some("isCircleToSearchEnable")
            }
            DbpOp::TextReplace { file, .. } => file == "etc/sysconfig/google.xml",
            _ => false,
        })
        .collect();
    assert_eq!(
        cts_ops.len(),
        7,
        "seven circle-to-search ops (4 base + 3 A17)"
    );
    let mut sysui = false;
    let mut settings = false;
    let mut declared = String::new();
    let mut text_ops = 0usize;
    for op in cts_ops {
        match op {
            DbpOp::InvokeConstBool {
                scan_class,
                target_method,
                value,
                ..
            } if scan_class.contains("AssistManager") => {
                assert_eq!(target_method, "isDeviceRow");
                assert!(*value);
                sysui = true;
            }
            DbpOp::InvokeConstBool {
                scan_method,
                target_method,
                value,
                ..
            } => {
                assert_eq!(scan_method.as_deref(), Some("isCircleToSearchEnable"));
                assert_eq!(target_method, "isPrcVersion");
                assert!(!*value);
                settings = true;
            }
            DbpOp::TextReplace {
                partition,
                file,
                from,
                to,
                ..
            } => {
                assert_eq!(partition, "product");
                assert_eq!(file, "etc/sysconfig/google.xml");
                assert_eq!(
                    from.len(),
                    to.len(),
                    "google.xml swap must be size-preserving"
                );
                declared.push_str(to);
                text_ops += 1;
            }
            _ => panic!("unexpected op in the merged circle-to-search ops"),
        }
    }
    assert_eq!(text_ops, 4, "google.xml feature swaps (2 base + 2 A17)");
    for feature in [
        "com.google.android.feature.CONTEXTUAL_SEARCH\"",
        "com.google.android.feature.GEMINI_EXPERIENCE\"",
        "com.google.android.feature.CONTEXTUAL_SEARCH_LIVE_TRANSLATE\"",
    ] {
        assert!(
            declared.contains(feature),
            "google.xml must declare {feature}"
        );
    }
    assert!(sysui && settings, "both CtS dex ops must parse");

    let pgs = uc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::InvokeConstBool { scan_class, .. }
                    if scan_class.contains("PowerMenuPreferenceController"))
        })
        .expect("unlock-common power-menu op");
    match pgs {
        DbpOp::InvokeConstBool {
            file,
            scan_class,
            target_class,
            target_method,
            value,
            ..
        } => {
            assert_eq!(file, "system/priv-app/ZuiSettings/ZuiSettings.apk");
            assert!(scan_class.contains("PowerMenuPreferenceController"));
            assert_eq!(target_class, "Lcom/lenovo/common/utils/LenovoUtils;");
            assert_eq!(target_method, "isRowVersion");
            assert!(*value, "must force isRowVersion -> true");
        }
        _ => panic!("unlock-common power-menu op must use invoke_const_bool"),
    }
    let pgs = uc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, .. }
                    if class.contains("VoiceInteractionManagerServiceStub"))
        })
        .expect("unlock-common voice-interaction recovery op");
    match pgs {
        DbpOp::MethodCodePatch {
            partition,
            file,
            class,
            method,
            proto,
            symbols,
            replacements,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/framework/services.jar");
            assert_eq!(
                class,
                "Lcom/android/server/voiceinteraction/VoiceInteractionManagerService$VoiceInteractionManagerServiceStub;"
            );
            assert_eq!(method, "switchImplementationIfNeededNoTracingLocked");
            assert_eq!(proto, "(Z)V");
            assert!(!symbols.is_empty());
            assert_eq!(replacements.len(), 1);
            assert_eq!(replacements[0].expected, 1);
            assert_eq!(
                replacements[0].from,
                "1a 01 ${voice_interaction_service:u16}"
            );
            assert_eq!(replacements[0].to, "1a 01 ${assistant:u16}");
        }
        _ => panic!("unlock-common voice-interaction op must use method_code_patch"),
    }

    let dt = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::InvokeConstBool { scan_class, .. }
                    if scan_class == "Lcom/zui/font/activity/FontActivity;")
        })
        .expect("debloat-common FontActivity op");
    match dt {
        DbpOp::InvokeConstBool {
            file,
            scan_class,
            scan_method,
            target_class,
            target_method,
            proto,
            value,
            ..
        } => {
            assert_eq!(file, "system/priv-app/ZuiHomeSettings/ZuiHomeSettings.apk");
            assert_eq!(scan_class, "Lcom/zui/font/activity/FontActivity;");
            assert_eq!(scan_method.as_deref(), None);
            assert_eq!(target_class, "Lcom/zui/font/util/Utilities;");
            assert_eq!(target_method, "isBusinessProject");
            assert_eq!(proto, "(Landroid/content/Context;)Z");
            assert!(
                *value,
                "font online catalog gate must force isBusinessProject -> true"
            );
        }
        _ => panic!("debloat-common must contain the FontActivity invoke_const_bool op"),
    }

    let sc = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodNop { class, .. }
                    if class == "Lcom/android/server/usage/StorageStatsService;")
        })
        .expect("fix-common storage-stats op");
    match sc {
        DbpOp::MethodNop {
            partition,
            file,
            class,
            method,
            proto,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/framework/services.jar");
            assert_eq!(class, "Lcom/android/server/usage/StorageStatsService;");
            assert_eq!(method, "computeAppStatsByDataTypes");
            assert_eq!(
                proto,
                "(Landroid/content/pm/PackageStats;Ljava/lang/String;Ljava/lang/String;)V"
            );
        }
        _ => panic!("fix-common storage-stats op must use method_nop"),
    }

    let recents_layout = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class.contains("RecentTasksController") && method == "accept")
        })
        .expect("fix-common recents layout op");
    let recents_finish = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class.contains("RecentsTransitionHandler") && method == "finishInner")
        })
        .expect("fix-common recents finishInner op");
    let recents_launcher = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/android/quickstep/RecentsActivity;" && method == "M")
        })
        .expect("fix-common recents launcher op");
    for (op, expected_replacements, systemui) in [
        (recents_layout, 8usize, true),
        (recents_finish, 2, true),
        (recents_launcher, 1, false),
    ] {
        match op {
            DbpOp::MethodCodePatch {
                partition,
                file,
                symbols,
                replacements,
                ..
            } => {
                if systemui {
                    assert_eq!(partition, "system_ext");
                    assert_eq!(file, "priv-app/ZuiSystemUI/ZuiSystemUI.apk");
                } else {
                    assert_eq!(partition, "system");
                    assert_eq!(file, "system/priv-app/ZuiLauncher/ZuiLauncher.apk");
                }
                assert!(!symbols.is_empty(), "recents ops must resolve DEX symbols");
                assert_eq!(replacements.len(), expected_replacements);
            }
            _ => panic!("recents fix op must use method_code_patch"),
        }
    }

    let wj = load_dbp(&patches_dir().join("debloat-wuji.dbp")).expect("debloat-wuji.dbp");
    let ba = wj
        .ops
        .iter()
        .find(|op| matches!(op, DbpOp::ZipEntryReplace { .. }))
        .expect("debloat-wuji bootanimation op");
    match ba {
        DbpOp::ZipEntryReplace {
            partition,
            file,
            entries,
            payload,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/media/bootanimation.zip");
            assert_eq!(entries.len(), 22);
            assert!(entries.iter().all(|e| e.starts_with("part1/")));
            let parsed = parse_code_template(payload).expect("payload must be hex");
            assert!(parsed.slots.is_empty());
            assert_eq!(parsed.bytes.len(), 69);
            assert_eq!(&parsed.bytes[..8], b"\x89PNG\r\n\x1a\n");
        }
        _ => panic!("debloat-wuji bootanimation op must use zip_entry_replace"),
    }

    let da = uc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodConstBool { class, .. }
                    if class == "Lcom/lenovo/settings/sound/dolby/BaseDolbyController;")
        })
        .expect("unlock-common Dolby switch-enable op");
    match da {
        DbpOp::MethodConstBool {
            partition,
            file,
            class,
            method,
            proto,
            value,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiSettings/ZuiSettings.apk");
            assert_eq!(
                class,
                "Lcom/lenovo/settings/sound/dolby/BaseDolbyController;"
            );
            assert_eq!(method, "isDolbySwitchEnable");
            assert_eq!(proto, "()Z");
            assert!(*value);
        }
        _ => panic!("unlock-common Dolby switch-enable op must use method_const_bool"),
    }
    let da = uc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/lenovo/settings/sound/dolby/DolbySwitchPreferenceController;"
                        && method == "updateState")
        })
        .expect("unlock-common Dolby updateState op");
    match da {
        DbpOp::MethodCodePatch {
            partition,
            file,
            class,
            method,
            proto,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiSettings/ZuiSettings.apk");
            assert_eq!(
                class,
                "Lcom/lenovo/settings/sound/dolby/DolbySwitchPreferenceController;"
            );
            assert_eq!(method, "updateState");
            assert_eq!(proto, "(Landroidx/preference/Preference;)V");
            assert_eq!(replacements.len(), 1);
            assert_eq!(replacements[0].from, "0a 01 38 01 06 00");
            assert_eq!(replacements[0].to, "0a 01 00 00 00 00");
            assert_eq!(replacements[0].expected, 1);
        }
        _ => panic!("unlock-common Dolby updateState op must use method_code_patch"),
    }
    let da = uc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/android/server/audio/AudioService;"
                        && method == "setWiredDeviceConnectionState")
        })
        .expect("unlock-common wired-device-state op");
    match da {
        DbpOp::MethodCodePatch {
            partition,
            file,
            class,
            method,
            proto,
            symbols,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/framework/services.jar");
            assert_eq!(class, "Lcom/android/server/audio/AudioService;");
            assert_eq!(method, "setWiredDeviceConnectionState");
            assert_eq!(
                proto,
                "(Landroid/media/AudioDeviceAttributes;ILjava/lang/String;)V"
            );
            assert_eq!(symbols.len(), 1);
            assert_eq!(replacements.len(), 1);
            assert_eq!(replacements[0].from, "0c 05 71 30 ${put_int:u16} 75 06");
            assert_eq!(replacements[0].to, "0c 05 00 00 00 00 00 00");
            assert_eq!(replacements[0].expected, 1);
        }
        _ => panic!("unlock-common wired-device-state op must use method_code_patch"),
    }
    let da = uc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/android/server/audio/AudioService$AudioHandler;"
                        && method == "handleMessage")
        })
        .expect("unlock-common Dolby handler op");
    match da {
        DbpOp::MethodCodePatch {
            partition,
            file,
            class,
            method,
            proto,
            symbols,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/framework/services.jar");
            assert_eq!(
                class,
                "Lcom/android/server/audio/AudioService$AudioHandler;"
            );
            assert_eq!(method, "handleMessage");
            assert_eq!(proto, "(Landroid/os/Message;)V");
            assert_eq!(symbols.len(), 2);
            assert_eq!(replacements.len(), 1);
            assert_eq!(
                replacements[0].from,
                "1a 00 ${dlb_dap_state:u16} 71 30 ${put_int:u16} 0d 01"
            );
            assert_eq!(
                replacements[0].to,
                "1a 00 ${dlb_dap_state:u16} 00 00 00 00 00 00"
            );
            assert_eq!(replacements[0].expected, 1);
        }
        _ => panic!("unlock-common Dolby handler op must use method_code_patch"),
    }

    // The telephony debloat ops live in debloat-common; the ZuiMessage and
    // DongDe fix ops moved to fix-common.
    let tc = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodNop { file, class, method, .. }
                    if file == "system/priv-app/ZuiTelecom/ZuiTelecom.apk"
                        && class == "Lcom/ted/number/TedServiceHelper;"
                        && method == "bindService")
        })
        .expect("debloat-common ZuiTelecom ted bind nop");
    match tc {
        DbpOp::MethodNop {
            partition,
            file,
            class,
            method,
            proto,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiTelecom/ZuiTelecom.apk");
            assert_eq!(class, "Lcom/ted/number/TedServiceHelper;");
            assert_eq!(method, "bindService");
            assert_eq!(proto, "()V");
        }
        _ => panic!("debloat-common ZuiTelecom op must nop TedServiceHelper.bindService"),
    }
    let tc = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodNop { file, class, method, .. }
                    if file == "system/priv-app/ZuiDialer/ZuiDialer.apk"
                        && class == "Ls5/a;"
                        && method == "f")
        })
        .expect("debloat-common dialer ted bind nop");
    match tc {
        DbpOp::MethodNop {
            partition,
            file,
            class,
            method,
            proto,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiDialer/ZuiDialer.apk");
            assert_eq!(class, "Ls5/a;");
            assert_eq!(method, "f");
            assert_eq!(proto, "()V");
        }
        _ => panic!("debloat-common ZuiDialer op must nop the dialer ted bind"),
    }
    let tc = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodConstBool { file, class, method, .. }
                    if file == "system/priv-app/ZuiDialer/ZuiDialer.apk"
                        && class == "Lm2/h;"
                        && method == "a")
        })
        .expect("debloat-common mark-number toggle op");
    match tc {
        DbpOp::MethodConstBool {
            partition,
            file,
            class,
            method,
            proto,
            value,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiDialer/ZuiDialer.apk");
            assert_eq!(class, "Lm2/h;");
            assert_eq!(method, "a");
            assert_eq!(proto, "()Z");
            assert!(!*value);
        }
        _ => panic!("debloat-common ZuiDialer op must hide the mark-number toggle"),
    }
    let tc = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodNop { file, class, method, .. }
                    if file == "system/priv-app/ZuiContacts/ZuiContacts.apk"
                        && class == "Ld1/a;"
                        && method == "f")
        })
        .expect("debloat-common contacts ted bind nop");
    match tc {
        DbpOp::MethodNop {
            partition,
            file,
            class,
            method,
            proto,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiContacts/ZuiContacts.apk");
            assert_eq!(class, "Ld1/a;");
            assert_eq!(method, "f");
            assert_eq!(proto, "()V");
        }
        _ => panic!("debloat-common ZuiContacts op must nop the contacts ted bind"),
    }
    let tc = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodNop { file, class, method, .. }
                    if file == "system/priv-app/ZuiMessage/ZuiMessage.apk"
                        && class == "Lcom/ted/number/TedServiceHelper;"
                        && method == "bindService")
        })
        .expect("debloat-common message ted bind nop");
    match tc {
        DbpOp::MethodNop {
            partition,
            file,
            class,
            method,
            proto,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiMessage/ZuiMessage.apk");
            assert_eq!(class, "Lcom/ted/number/TedServiceHelper;");
            assert_eq!(method, "bindService");
            assert_eq!(proto, "()V");
        }
        _ => panic!("debloat-common ZuiMessage op must nop the message ted bind"),
    }
    let tc = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodConstBool { class, method, .. }
                    if class == "Lcom/zui/callsettings/OperatorFunctionUtil;"
                        && method == "isEnableMarkNumber")
        })
        .expect("debloat-common isEnableMarkNumber op");
    match tc {
        DbpOp::MethodConstBool {
            partition,
            file,
            class,
            method,
            proto,
            value,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiCallSettings/ZuiCallSettings.apk");
            assert_eq!(class, "Lcom/zui/callsettings/OperatorFunctionUtil;");
            assert_eq!(method, "isEnableMarkNumber");
            assert_eq!(proto, "(Landroid/content/Context;)Z");
            assert!(!*value);
        }
        _ => panic!("debloat-common ZuiCallSettings op must pin isEnableMarkNumber false"),
    }
    let tc = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodNop { class, method, .. }
                    if class == "Lcom/zui/callsettings/OperatorFunctionUtil;"
                        && method == "setEnableMarkNumber")
        })
        .expect("debloat-common setEnableMarkNumber op");
    match tc {
        DbpOp::MethodNop {
            partition,
            file,
            class,
            method,
            proto,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiCallSettings/ZuiCallSettings.apk");
            assert_eq!(class, "Lcom/zui/callsettings/OperatorFunctionUtil;");
            assert_eq!(method, "setEnableMarkNumber");
            assert_eq!(proto, "(Landroid/content/Context;Z)V");
        }
        _ => panic!("debloat-common ZuiCallSettings op must nop the mark-number write"),
    }
    let tc = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, replacements, .. }
                    if class == "Lcom/zui/callsettings/appcompat/AdvancedCallSetingsFragmentCompat;"
                        && method == "onCreate"
                        && replacements.len() == 1
                        && replacements[0].from.contains("71 10 f9 a9"))
        })
        .expect("debloat-common compat mark-number hide op");
    match tc {
        DbpOp::MethodCodePatch {
            partition,
            file,
            proto,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiCallSettings/ZuiCallSettings.apk");
            assert_eq!(proto, "(Landroid/os/Bundle;)V");
            assert_eq!(replacements.len(), 1);
            assert_eq!(replacements[0].expected, 1);
            assert!(
                replacements[0].to.contains("6e 10 5f 5f")
                    && replacements[0].to.contains("6e 20 b0 60"),
                "compat mark-number row must leave its preference group"
            );
        }
        _ => panic!("compat mark-number op must drop the preference row"),
    }
    let tc = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodConstBool { class, method, .. }
                    if class == "Lcom/android/incallui/InCallPresenter;" && method == "isSupportAI")
        })
        .expect("debloat-common in-call AI op");
    match tc {
        DbpOp::MethodConstBool {
            partition,
            file,
            class,
            method,
            proto,
            value,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiDialer/ZuiDialer.apk");
            assert_eq!(class, "Lcom/android/incallui/InCallPresenter;");
            assert_eq!(method, "isSupportAI");
            assert_eq!(proto, "()Z");
            assert!(!*value);
        }
        _ => panic!("debloat-common ZuiDialer op must disable the AI in-call pills"),
    }

    // The missing com.lenovoconnect.aoac.pad app (DongDe) must not kill
    // SystemUI or Settings.
    let tc = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::InvokeConstBool { target_class, target_method, .. }
                    if target_class == "Lcom/android/systemui/util/XSystemUtil;"
                        && target_method == "isDevicePrc")
        })
        .expect("debloat-common isDevicePrc op");
    match tc {
        DbpOp::InvokeConstBool {
            partition,
            file,
            scan_class,
            scan_method,
            target_class,
            target_method,
            value,
            ..
        } => {
            assert_eq!(partition, "system_ext");
            assert_eq!(file, "priv-app/ZuiSystemUI/ZuiSystemUI.apk");
            assert_eq!(
                scan_class,
                "Lcom/android/systemui/statusbar/phone/ZuiCentralSurfacesImpl;"
            );
            assert_eq!(scan_method.as_deref(), Some("start"));
            assert_eq!(target_class, "Lcom/android/systemui/util/XSystemUtil;");
            assert_eq!(target_method, "isDevicePrc");
            assert!(!*value);
        }
        _ => panic!("debloat-common op must pin isDevicePrc false in start"),
    }
    let tc = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::NopInvoke { scan_class, .. }
                    if scan_class == "Lcom/zui/simsettings/preference/SimAccountPreference$1;")
        })
        .expect("fix-common SimAccountPreference nop");
    match tc {
        DbpOp::NopInvoke {
            partition,
            file,
            scan_class,
            scan_method,
            target_class,
            target_method,
            anchor_string,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiSettings/ZuiSettings.apk");
            assert_eq!(
                scan_class,
                "Lcom/zui/simsettings/preference/SimAccountPreference$1;"
            );
            assert_eq!(scan_method, "onClick");
            assert_eq!(target_class, "Landroid/content/pm/PackageManager;");
            assert_eq!(target_method, "setComponentEnabledSetting");
            assert_eq!(anchor_string.as_deref(), Some("com.lenovoconnect.aoac.pad"));
        }
        _ => panic!("fix-common op must drop the unchecked setComponentEnabledSetting"),
    }
    let tc = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/zui/simsettings/preference/SimAccountPreference;"
                        && method == "onBindViewHolder")
        })
        .expect("fix-common SimAccountPreference patch");
    match tc {
        DbpOp::MethodCodePatch {
            partition,
            file,
            class,
            method,
            proto,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiSettings/ZuiSettings.apk");
            assert_eq!(
                class,
                "Lcom/zui/simsettings/preference/SimAccountPreference;"
            );
            assert_eq!(method, "onBindViewHolder");
            assert_eq!(proto, "(Landroidx/preference/PreferenceViewHolder;)V");
            assert_eq!(replacements.len(), 2);
        }
        _ => panic!("fix-common op must grey out sim_account2"),
    }

    let adb = load_dbp(&patches_dir().join("enable-adb-debug.dbp")).expect("enable-adb-debug.dbp");
    let adb_system = adb
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::TextReplace { partition, file, .. }
                    if partition == "system" && file == "system/build.prop")
        })
        .expect("enable-adb-debug system build.prop op");
    match adb_system {
        DbpOp::TextReplace {
            partition,
            file,
            from,
            to,
            all,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/build.prop");
            assert_eq!(from, "ro.adb.secure=1\n");
            assert_eq!(to, "ro.adb.secure=0\n");
            assert_eq!(from.len(), to.len());
            assert!(!*all);
        }
        _ => panic!("enable-adb-debug op must replace ro.adb.secure in system build.prop"),
    }
    let adb_vendor = adb
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::TextReplace { partition, file, .. }
                    if partition == "vendor" && file == "build.prop")
        })
        .expect("enable-adb-debug vendor build.prop op");
    match adb_vendor {
        DbpOp::TextReplace {
            partition,
            file,
            from,
            to,
            ..
        } => {
            assert_eq!(partition, "vendor");
            assert_eq!(file, "build.prop");
            assert_eq!(from, "ro.adb.secure=1\n");
            assert_eq!(to, "ro.adb.secure=0\n");
        }
        _ => panic!("enable-adb-debug op must replace ro.adb.secure in vendor build.prop"),
    }
    let adb_usb = adb
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::TextReplace { file, .. }
                    if file == "etc/init/hw/init.qcom.usb.rc")
        })
        .expect("enable-adb-debug USB config op");
    match adb_usb {
        DbpOp::TextReplace {
            partition,
            file,
            from,
            to,
            ..
        } => {
            assert_eq!(partition, "vendor");
            assert_eq!(file, "etc/init/hw/init.qcom.usb.rc");
            assert_eq!(from.len(), to.len());
            assert!(to.contains("persist.sys.usb.config adb"));
        }
        _ => panic!("enable-adb-debug USB op must reseed persist.sys.usb.config=adb"),
    }

    let ha = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, .. }
                    if class == "Lcom/zui/server/pm/ZuiHiddenAppsService;")
        })
        .expect("fix-common hiddenapps NPE op");
    match ha {
        DbpOp::MethodCodePatch {
            partition,
            file,
            class,
            method,
            proto,
            symbols,
            replacements,
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/framework/services.jar");
            assert_eq!(class, "Lcom/zui/server/pm/ZuiHiddenAppsService;");
            assert_eq!(method, "$r8$lambda$uoQ3J380nW_sr1I4_wL-x4q-pDY");
            assert_eq!(proto, "(Ljava/lang/String;ILjava/util/Map$Entry;)Z");
            assert_eq!(symbols.len(), 2);
            assert_eq!(replacements.len(), 1);
            assert_eq!(
                replacements[0].from,
                "6e 20 ${object_equals:u16} 01 00 0a 01"
            );
            assert_eq!(
                replacements[0].to,
                "71 20 ${objects_equals:u16} 01 00 0a 01"
            );
            assert_eq!(replacements[0].expected, 1);
        }
        _ => panic!("fix-common hiddenapps op must use method_code_patch"),
    }
}

/// Rewire the ZuiHiddenApps null-name NPE to java.util.Objects.equals on
/// the real services.jar. Set an older TB324ZC stock services.jar via
/// `DYNOBOX_HIDDENAPPS_NPE_ZUXOS223_SERVICES_JAR`; optionally
/// `DYNOBOX_HIDDENAPPS_NPE_ZUXOS223_DEX_OUT` to dump the patched dex for
/// disassembly.
#[test]
#[ignore = "fixture: set DYNOBOX_HIDDENAPPS_NPE_ZUXOS223_SERVICES_JAR"]
fn bundled_hiddenapps_npe_fix_lands_on_real_services_jar() {
    use sha2::{Digest, Sha256};

    let path = crate::test_fixtures::env("DYNOBOX_HIDDENAPPS_NPE_ZUXOS223_SERVICES_JAR");
    let doc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let op = doc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/zui/server/pm/ZuiHiddenAppsService;"
                        && method == "$r8$lambda$uoQ3J380nW_sr1I4_wL-x4q-pDY"
            )
        })
        .expect("fix-common hiddenapps NPE op");

    let jar = std::fs::read(path).expect("read services.jar");
    assert_eq!(jar.len(), 25_460_514, "unexpected services.jar size");
    let digest = Sha256::digest(&jar)
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<String>();
    assert_eq!(
        digest, "EB348E3AEAF9A1E28DBC0D7913BECB6D44B9340CEDBD15078EFF9CFE2084E8EF",
        "unexpected services.jar digest"
    );

    let zip = crate::zip_util::parse_zip_central_directory(&jar).expect("parse services.jar zip");
    let mut landed = 0usize;
    let mut changed_entries = Vec::new();
    for entry in zip.entries.iter().filter(|entry| {
        entry.name.ends_with(".dex")
            && entry.compression_method == 0
            && !entry.uses_data_descriptor
            && !entry.is_zip64
            && entry.data_start + entry.compressed_size <= jar.len()
    }) {
        let original = &jar[entry.data_start..entry.data_start + entry.compressed_size];
        let mut dex = original.to_vec();
        if apply_one_op(&mut dex, op).unwrap() {
            landed += 1;
            assert_eq!(dex.len(), original.len(), "DEX size changed");
            assert_ne!(dex, original, "reported landing without a byte change");
            crate::dex_util::recompute_dex_header_sums(&mut dex);
            changed_entries.push(entry.name.clone());
            if let Ok(out) = std::env::var("DYNOBOX_HIDDENAPPS_NPE_ZUXOS223_DEX_OUT") {
                std::fs::write(&out, &dex).expect("write patched services DEX");
            }
        }
    }
    assert_eq!(landed, 1, "hiddenapps NPE fix must land exactly once");
    assert_eq!(changed_entries, ["classes3.dex"]);
}

#[test]
fn bundled_recents_paths_match_existing_systemui_and_launcher_patches() {
    let recents = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let circle = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let launcher = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();

    let systemui_path = circle
        .ops
        .iter()
        .find(|op| op.file().ends_with("/ZuiSystemUI.apk"))
        .map(|op| (op.partition(), op.file()))
        .expect("Circle to Search ZuiSystemUI target");
    let launcher_path = launcher
        .ops
        .iter()
        .find(|op| op.file().ends_with("/ZuiLauncher.apk"))
        .map(|op| (op.partition(), op.file()))
        .expect("debloat-common ZuiLauncher target");

    let mut systemui_ops = 0usize;
    let mut launcher_ops = 0usize;
    for op in &recents.ops {
        if op.file().ends_with("/ZuiSystemUI.apk")
            && matches!(op, DbpOp::MethodCodePatch { class, .. }
                    if class.contains("/recents/"))
        {
            assert_eq!((op.partition(), op.file()), systemui_path);
            systemui_ops += 1;
        } else if op.file().ends_with("/ZuiLauncher.apk") {
            assert_eq!((op.partition(), op.file()), launcher_path);
            launcher_ops += 1;
        }
    }
    assert_eq!(systemui_ops, 2);
    assert_eq!(
        launcher_ops, 8,
        "1 RecentsActivity guard + 5 ForceStopTask kill-policy ops + the default grid key guard + the app-pair snap guard"
    );
}

/// Apply the reboot-state voice-interaction recovery to every configured
/// supported stock services.jar fixture. Matching `*_DEX_OUT` values
/// optionally write the patched DEX entry for disassembly.
#[test]
fn bundled_show_power_gesture_recovery_lands_on_real_services_jar() {
    use sha2::{Digest, Sha256};

    fn land_on_jar(jar: &[u8], op: &DbpOp, out: Option<&str>) -> (usize, Vec<String>) {
        let zip =
            crate::zip_util::parse_zip_central_directory(jar).expect("parse services.jar zip");
        let mut landed = 0usize;
        let mut changed_entries = Vec::new();
        for entry in zip.entries.iter().filter(|entry| {
            entry.name.ends_with(".dex")
                && entry.compression_method == 0
                && !entry.uses_data_descriptor
                && !entry.is_zip64
                && entry.data_start + entry.compressed_size <= jar.len()
        }) {
            let original = &jar[entry.data_start..entry.data_start + entry.compressed_size];
            let mut dex = original.to_vec();
            if apply_one_op(&mut dex, op).unwrap() {
                landed += 1;
                assert_eq!(dex.len(), original.len(), "DEX size changed");
                assert_ne!(dex, original, "reported landing without a byte change");
                crate::dex_util::recompute_dex_header_sums(&mut dex);
                changed_entries.push(entry.name.clone());
                if let Some(path) = out {
                    std::fs::write(path, &dex).expect("write patched services DEX");
                }
            }
        }
        (landed, changed_entries)
    }

    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let op = doc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::MethodCodePatch { class, method, .. }
                    if class.contains("VoiceInteractionManagerServiceStub;")
                        && method == "switchImplementationIfNeededNoTracingLocked"
            )
        })
        .expect("switchImplementationIfNeededNoTracingLocked method_code_patch");

    for (jar_env, out_env, expected_len, expected_digest, build) in [
        (
            "DYNOBOX_POWER_GESTURE_ZUXOS183_SERVICES_JAR",
            "DYNOBOX_POWER_GESTURE_ZUXOS183_DEX_OUT",
            25_090_736,
            "7867D0B1B7106B05CC0B8F4C6E1274028C7C72EE6FBF68109B6BD7D0CC95CD56",
            "ZUXOS 183",
        ),
        (
            "DYNOBOX_POWER_GESTURE_ZUXOS294_SERVICES_JAR",
            "DYNOBOX_POWER_GESTURE_ZUXOS294_DEX_OUT",
            25_102_804,
            "946CDD9E3944A6319BD91BD0E2D3D4D51D56F7F6DD1DF405E4875F3C5BD2864B",
            "ZUXOS 294",
        ),
    ] {
        let Ok(path) = std::env::var(jar_env) else {
            continue;
        };
        let jar = std::fs::read(path).expect("read services.jar");
        assert_eq!(jar.len(), expected_len, "unexpected {build} services size");
        let digest = Sha256::digest(&jar)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>();
        assert_eq!(
            digest, expected_digest,
            "unexpected {build} services digest"
        );

        let output = std::env::var(out_env).ok();
        let (landed, changed_entries) = land_on_jar(&jar, op, output.as_deref());
        assert_eq!(landed, 1, "{build} VIMS recovery must land exactly once");
        assert_eq!(changed_entries, ["classes3.dex"]);
    }
}

#[test]
fn bundled_recents_finish_inner_rejoin_defines_oem_log_tag() {
    let recents = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let (symbols, replacements) = recents
        .ops
        .iter()
        .find_map(|op| match op {
            DbpOp::MethodCodePatch {
                method,
                symbols,
                replacements,
                ..
            } if method == "finishInner" => Some((symbols, replacements)),
            _ => None,
        })
        .expect("finishInner method_code_patch");
    assert_eq!(replacements.len(), 2);

    // The entry goto at method pc 0x06 must skip the original-flow guard at
    // pc 0x1b and enter the hook body at pc 0x1d.
    let entry = parse_code_template(&replacements[0].to).unwrap();
    assert_eq!(entry.bytes, [0x29, 0x00, 0x17, 0x00]);

    // The cave replacement begins at method pc 0x1b. Every conditional
    // exit from the hook converges at pc 0x3d, so the shared rejoin tail
    // must define the OEM Slog tag in v8 before jumping back to pc 0x08.
    let cave = parse_code_template(&replacements[1].to).unwrap();
    let rejoin_tail_off = (0x3dusize - 0x1b) * 2;
    assert_eq!(
        &cave.bytes[rejoin_tail_off..rejoin_tail_off + 12],
        [
            0x55, 0x13, 0x00, 0x00, // iget-boolean v3, v1, mIsGesture
            0x1a, 0x08, 0x00, 0x00, // const-string v8, gesture_helper_tag
            0x29, 0x00, 0xc7, 0xff, // goto/16 pc 0x08 (-57 code units)
        ]
    );
    assert!(cave.slots.iter().any(|slot| {
        slot.name == "gesture_helper_tag" && slot.offset == rejoin_tail_off + 6 && slot.width == 2
    }));
    assert!(
        symbols
            .iter()
            .any(|symbol| symbol.name() == "gesture_helper_tag")
    );
}

/// Apply the bundled Recents body-shape alternatives to real SystemUI APK
/// fixtures. Matching `*_DEX_OUT` variables optionally write the patched
/// `classes2.dex`.
#[test]
fn bundled_recents_fix_lands_on_real_apk() {
    use sha2::{Digest, Sha256};

    let doc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let ops: Vec<&DbpOp> = doc
        .ops
        .iter()
        .filter(|op| {
            op.file() == "priv-app/ZuiSystemUI/ZuiSystemUI.apk"
                && matches!(op, DbpOp::MethodCodePatch { class, .. }
                        if class.contains("/recents/"))
        })
        .collect();
    assert_eq!(ops.len(), 2, "both Recents SystemUI ops");

    for (path_env, out_env, expected_len, expected_digest, expected_op_hits) in [
        (
            "DYNOBOX_ZUISYSTEMUI_APK",
            "DYNOBOX_ZUISYSTEMUI_DEX_OUT",
            221_867_547usize,
            "BD2C814D9D98BB4FC28055B0A376D04157F0623A5A4E44049596FE089A11BECC",
            [1usize, 1],
        ),
        (
            "DYNOBOX_ZUISYSTEMUI_ZUXOS294_APK",
            "DYNOBOX_ZUISYSTEMUI_ZUXOS294_DEX_OUT",
            221_892_123usize,
            "1388CBBA8FB6B7B61BE393F0BFB88F9572EB58A5DDB27B7C0C3FCC06C80B7290",
            [1usize, 1],
        ),
    ] {
        let Ok(path) = std::env::var(path_env) else {
            continue;
        };
        let apk = std::fs::read(path).expect("read ZuiSystemUI.apk");
        assert_eq!(apk.len(), expected_len, "unexpected ZuiSystemUI.apk size");
        let digest = Sha256::digest(&apk)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>();
        assert_eq!(digest, expected_digest, "unexpected ZuiSystemUI.apk digest");

        let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("parse APK zip");
        let mut landed = 0usize;
        let mut op_hits = vec![0usize; ops.len()];
        let mut changed_entries = Vec::new();
        for entry in zip.entries.iter().filter(|entry| {
            entry.name.ends_with(".dex")
                && entry.compression_method == 0
                && !entry.uses_data_descriptor
                && !entry.is_zip64
                && entry.data_start + entry.compressed_size <= apk.len()
        }) {
            let original = &apk[entry.data_start..entry.data_start + entry.compressed_size];
            let mut dex = original.to_vec();
            let mut entry_hits = 0usize;
            for (op_index, op) in ops.iter().enumerate() {
                if apply_one_op(&mut dex, op).unwrap() {
                    landed += 1;
                    entry_hits += 1;
                    op_hits[op_index] += 1;
                }
            }
            if entry_hits != 0 {
                assert_eq!(dex.len(), original.len(), "DEX size changed");
                assert_ne!(dex, original, "reported landing without a byte change");
                crate::dex_util::recompute_dex_header_sums(&mut dex);
                changed_entries.push(entry.name.clone());
                if let Ok(out) = std::env::var(out_env) {
                    std::fs::write(out, &dex).expect("write patched classes2.dex");
                }
            }
        }
        assert_eq!(
            landed, 2,
            "both Recents method patches must land once; per-op hits: {op_hits:?}"
        );
        assert_eq!(op_hits, expected_op_hits, "unexpected structural op hits");
        assert_eq!(changed_entries, ["classes2.dex"]);
    }
}

/// Apply the bundled symbolic Launcher patch to all supported real APK
/// fixtures.
#[test]
fn bundled_recents_launcher_guard_lands_on_supported_builds() {
    use sha2::{Digest, Sha256};

    fn launcher_ops(doc: &DbpDocument) -> Vec<&DbpOp> {
        doc.ops
            .iter()
            .filter(|op| {
                op.file() == "system/priv-app/ZuiLauncher/ZuiLauncher.apk"
                    && matches!(op, DbpOp::MethodCodePatch { class, .. }
                        if class == "Lcom/android/quickstep/RecentsActivity;")
            })
            .collect()
    }

    fn land_on_apk(apk: &[u8], ops: &[&DbpOp], out: Option<&str>) -> (usize, Vec<String>) {
        let zip = crate::zip_util::parse_zip_central_directory(apk).expect("parse APK zip");
        let mut landed = 0usize;
        let mut changed = Vec::new();
        for entry in zip.entries.iter().filter(|entry| {
            entry.name.ends_with(".dex")
                && entry.compression_method == 0
                && !entry.uses_data_descriptor
                && !entry.is_zip64
                && entry.data_start + entry.compressed_size <= apk.len()
        }) {
            let original = &apk[entry.data_start..entry.data_start + entry.compressed_size];
            let mut dex = original.to_vec();
            let mut entry_landed = false;
            for op in ops {
                if apply_one_op(&mut dex, op).unwrap() {
                    landed += 1;
                    entry_landed = true;
                }
            }
            if entry_landed {
                assert_eq!(dex.len(), original.len(), "DEX size changed");
                crate::dex_util::recompute_dex_header_sums(&mut dex);
                changed.push(entry.name.clone());
                if let Some(path) = out {
                    std::fs::write(path, dex).expect("write patched launcher classes2.dex");
                }
            }
        }
        (landed, changed)
    }

    let doc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let ops = launcher_ops(&doc);
    assert_eq!(ops.len(), 1, "one pool-layout-independent Launcher op");

    if let Ok(path) = std::env::var("DYNOBOX_ZUILAUNCHER_ZUI18_APK") {
        let apk = std::fs::read(path).expect("read ZUI 18 ZuiLauncher.apk");
        assert_eq!(apk.len(), 47_744_193, "unexpected ZUI 18 launcher size");
        let digest = Sha256::digest(&apk)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>();
        assert_eq!(
            digest, "4940CFBDBB0BF712B5F6AB91CA4202F98E8FDC450A7E953123723DEF29F3034E",
            "unexpected ZUI 18 launcher digest"
        );
        let output = std::env::var("DYNOBOX_ZUILAUNCHER_ZUI18_DEX_OUT").ok();
        let (landed, changed) = land_on_apk(&apk, &ops, output.as_deref());
        assert_eq!(landed, 1, "ZUI 18 launcher guard must land once");
        assert_eq!(changed, ["classes2.dex"]);
    }

    if let Ok(path) = std::env::var("DYNOBOX_ZUILAUNCHER_ZUXOS294_APK") {
        let apk = std::fs::read(path).expect("read ZUXOS 1.5.10.294 ZuiLauncher.apk");
        assert_eq!(apk.len(), 47_480_434, "unexpected ZUXOS 294 launcher size");
        let digest = Sha256::digest(&apk)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>();
        assert_eq!(
            digest, "D2C28B0F939222FE56BD851AC63CE952705E79A3CBB87FB9C244192C6F4C7829",
            "unexpected ZUXOS 294 launcher digest"
        );
        let output = std::env::var("DYNOBOX_ZUILAUNCHER_ZUXOS294_DEX_OUT").ok();
        let (landed, changed) = land_on_apk(&apk, &ops, output.as_deref());
        assert_eq!(landed, 1, "ZUXOS 294 launcher guard must land once");
        assert_eq!(changed, ["classes2.dex"]);
    }

    if let Ok(path) = std::env::var("DYNOBOX_ZUILAUNCHER_ZUXOS15_APK") {
        let apk = std::fs::read(path).expect("read ZUXOS 1.5 ZuiLauncher.apk");
        assert_eq!(apk.len(), 47_480_434, "unexpected ZUXOS launcher size");
        let digest = Sha256::digest(&apk)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>();
        assert_eq!(
            digest, "09846E491C3978B1A9F8A83F11D60F58CE1100CD0B5B160311A497B1F60A06C1",
            "unexpected ZUXOS launcher digest"
        );
        let (landed, changed) = land_on_apk(&apk, &ops, None);
        assert_eq!(landed, 1, "TB322 Launcher guard must land once");
        assert_eq!(changed, ["classes2.dex"]);
    }
}

/// The two exact User Experience row shapes are mutually exclusive build
/// pins. Each supported APK must land exactly one and cleanly skip the
/// other. Optional `*_DEX_OUT` values are output directories.
#[test]
fn setupwizard_user_experience_row_lands_on_supported_builds() {
    use sha2::{Digest, Sha256};

    let doc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let ops: Vec<_> = doc
        .ops
        .iter()
        .filter(|op| {
            matches!(
                op,
                DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/zui/setupwizard/PrivacyAndSettingActivity;"
                        && method == "initView"
            )
        })
        .collect();
    assert_eq!(ops.len(), 2, "one exact shape per supported build");

    for (path_env, out_env, expected_len, expected_digest, expected_hits) in [
        (
            "DYNOBOX_ZUISETUPWIZARD_APK",
            "DYNOBOX_ZUISETUPWIZARD_DEX_OUT",
            28_232_715usize,
            "FDD75DD679578E9FD6F05475229B28D48CEA7C4B86CAE726BBB8FD447E14E108",
            [1usize, 0],
        ),
        (
            "DYNOBOX_ZUISETUPWIZARD_ZUXOS183_APK",
            "DYNOBOX_ZUISETUPWIZARD_ZUXOS183_DEX_OUT",
            45_984_916usize,
            "A8414B5624D82EE78EC81D911C094A8AC945196ACBF86B1EE6CF791E947C22C5",
            [0usize, 1],
        ),
    ] {
        let Ok(path) = std::env::var(path_env) else {
            continue;
        };
        let apk = std::fs::read(path).expect("read setup-wizard APK");
        assert_eq!(apk.len(), expected_len, "unexpected setup-wizard size");
        let digest = Sha256::digest(&apk)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>();
        assert_eq!(digest, expected_digest, "unexpected setup-wizard digest");
        let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("parse APK");
        let mut hits = [0usize; 2];
        for entry in zip.entries.iter().filter(|entry| {
            entry.name.ends_with(".dex")
                && entry.compression_method == 0
                && !entry.uses_data_descriptor
                && !entry.is_zip64
                && entry.data_start + entry.compressed_size <= apk.len()
        }) {
            let original = &apk[entry.data_start..entry.data_start + entry.compressed_size];
            for (index, op) in ops.iter().enumerate() {
                let mut dex = original.to_vec();
                if apply_one_op(&mut dex, op).unwrap() {
                    hits[index] += 1;
                }
            }
            let mut patched = original.to_vec();
            let changed = ops
                .iter()
                .filter(|op| apply_one_op(&mut patched, op).unwrap())
                .count();
            if changed > 0
                && let Ok(out) = std::env::var(out_env)
            {
                crate::dex_util::recompute_dex_header_sums(&mut patched);
                std::fs::create_dir_all(&out).unwrap();
                std::fs::write(std::path::Path::new(&out).join(&entry.name), patched).unwrap();
            }
        }
        assert_eq!(hits, expected_hits, "unexpected pinned row-op hits");
    }
}

/// Report and assert per-op DEX landing counts for both debloat documents
/// on each pinned TB322 build. The `.063` fixture is read from its original
/// system image; another older release uses the three decoded-system APK paths.
#[test]
fn debloat_setupwizard_and_settings_op_counts_on_supported_builds() {
    fn read_system_apk(image: &Path, path: &str) -> Vec<u8> {
        read_file_from_ext4(image, path)
            .expect("read system image")
            .unwrap_or_else(|| panic!("missing {path} in system image"))
            .0
    }

    fn dex_landing_count(apk: &[u8], op: &DbpOp) -> usize {
        let zip = crate::zip_util::parse_zip_central_directory(apk).expect("parse APK");
        zip.entries
            .iter()
            .filter(|entry| {
                entry.name.ends_with(".dex")
                    && entry.compression_method == 0
                    && !entry.uses_data_descriptor
                    && !entry.is_zip64
                    && entry.data_start + entry.compressed_size <= apk.len()
            })
            .filter(|entry| {
                let mut dex =
                    apk[entry.data_start..entry.data_start + entry.compressed_size].to_vec();
                apply_one_op(&mut dex, op).expect("apply op")
            })
            .count()
    }

    let mut fixtures: Vec<(&str, BTreeMap<&str, Vec<u8>>)> = Vec::new();
    if let Ok(path) = std::env::var("DYNOBOX_ZUISETTINGS_SYSTEM_IMG") {
        let image = Path::new(&path);
        fixtures.push((
            ".063",
            BTreeMap::from([
                (
                    "system/priv-app/ZUISetupWizardExtPRC/ZUISetupWizardExtPRC.apk",
                    read_system_apk(
                        image,
                        "system/priv-app/ZUISetupWizardExtPRC/ZUISetupWizardExtPRC.apk",
                    ),
                ),
                (
                    "system/priv-app/ZuiSettings/ZuiSettings.apk",
                    read_system_apk(image, "system/priv-app/ZuiSettings/ZuiSettings.apk"),
                ),
                (
                    "system/priv-app/LenovoID/LenovoID.apk",
                    read_system_apk(image, "system/priv-app/LenovoID/LenovoID.apk"),
                ),
            ]),
        ));
    }
    if let (Ok(setup), Ok(settings), Ok(lenovo_id)) = (
        std::env::var("DYNOBOX_ZUISETUPWIZARD_ZUXOS183_APK"),
        std::env::var("DYNOBOX_ZUISETTINGS_ZUXOS183_APK"),
        std::env::var("DYNOBOX_LENOVOID_ZUXOS183_APK"),
    ) {
        fixtures.push((
            ".183",
            BTreeMap::from([
                (
                    "system/priv-app/ZUISetupWizardExtPRC/ZUISetupWizardExtPRC.apk",
                    std::fs::read(setup).expect("read .183 setup wizard"),
                ),
                (
                    "system/priv-app/ZuiSettings/ZuiSettings.apk",
                    std::fs::read(settings).expect("read .183 settings"),
                ),
                (
                    "system/priv-app/LenovoID/LenovoID.apk",
                    std::fs::read(lenovo_id).expect("read .183 LenovoID"),
                ),
            ]),
        ));
    }

    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();

    fn find_op<'a>(
        docs: [&'a DbpDocument; 2],
        what: &str,
        pred: impl Fn(&DbpOp) -> bool,
    ) -> &'a DbpOp {
        docs.into_iter()
            .flat_map(|doc| doc.ops.iter())
            .find(|op| pred(op))
            .unwrap_or_else(|| panic!("missing {what}"))
    }

    // The former setup-wizard ops (debloat-common + unlock-common), in
    // their original order.
    let setup_ops: Vec<&DbpOp> = dc
        .ops
        .iter()
        .chain(uc.ops.iter())
        .filter(|op| match op {
            DbpOp::InvokeConstBool {
                scan_class,
                scan_method,
                ..
            } => {
                scan_class.contains("ZuiUtils")
                    || scan_class.contains("CompleteLandActivity")
                    || (scan_class.contains("DeviceActivationForWifiActivity")
                        && scan_method.as_deref() == Some("startPrivacySettingsActivity"))
            }
            DbpOp::FieldConstBool { scan_class, .. } => {
                scan_class.contains("DeviceActivationForWifiActivity")
            }
            DbpOp::IntentActionBroadcast { .. } | DbpOp::MethodBroadcastFinish { .. } => true,
            DbpOp::MethodCodePatch { class, .. } => {
                class == "Lcom/zui/setupwizard/PrivacyAndSettingActivity;"
            }
            _ => false,
        })
        .collect();
    assert_eq!(setup_ops.len(), 10, "all ten setup-wizard ops must parse");

    // The settings ops the pinned expectations below describe, in their
    // original order. The battery-health, network-acceleration and
    // PenService ops added later are covered by the other settings
    // landing tests.
    let settings_ops: Vec<&DbpOp> = vec![
        find_op([&dc, &uc], "TopLevelLenovoAccount op", |op| {
            matches!(op, DbpOp::MethodConstInt { class, method, .. }
                    if class
                        == "Lcom/lenovo/settings/homepage/controller/TopLevelLenovoAccountPreferenceController;"
                        && method == "getAvailabilityStatus")
        }),
        find_op([&dc, &uc], "User Experience preference hide", |op| {
            matches!(op, DbpOp::PreferenceControllerHide { class, .. }
                    if class == "Lcom/lenovo/settings/privacy/UserExperienceSwitchController;")
        }),
        find_op([&dc, &uc], "User Experience suggestion const", |op| {
            matches!(op, DbpOp::MethodConstBool { class, method, .. }
                    if class == "Lcom/lenovo/settings/suggestion/UserExperienceSuggestionActivity;"
                        && method == "isSuggestionComplete")
        }),
        find_op([&dc, &uc], "User Experience suggestion patch", |op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/lenovo/settings/suggestion/UserExperienceSuggestionActivity;"
                        && method == "onCreate")
        }),
        find_op(
            [&dc, &uc],
            "User Experience deindex (Unsupported donor)",
            |op| {
                matches!(op, DbpOp::MethodCodeRedirect { class, donor_class, .. }
                    if class == "Lcom/lenovo/settings/privacy/UserExperienceSwitchController;"
                        && donor_class == "Lcom/lenovo/settings/widget/UnsupportedPreferenceController;")
            },
        ),
        find_op(
            [&dc, &uc],
            "User Experience deindex (SideSheet donor)",
            |op| {
                matches!(op, DbpOp::MethodCodeRedirect { class, donor_class, .. }
                    if class == "Lcom/lenovo/settings/privacy/UserExperienceSwitchController;"
                        && donor_class == "Lcom/google/android/material/sidesheet/SideSheetDialog;")
            },
        ),
        find_op([&dc, &uc], "TopLevelAccountEntry op", |op| {
            matches!(op, DbpOp::MethodConstInt { class, method, .. }
                    if class
                        == "Lcom/android/settings/accounts/TopLevelAccountEntryPreferenceController;"
                        && method == "getAvailabilityStatus")
        }),
        find_op([&dc, &uc], "Service hotline isPrcVersion op", |op| {
            matches!(op, DbpOp::InvokeConstBool { scan_class, target_method, value, .. }
                    if scan_class.contains("LenovoServicePreferenceController")
                        && target_method == "isPrcVersion"
                        && !*value)
        }),
        find_op([&dc, &uc], "Service hotline isRowVersion op", |op| {
            matches!(op, DbpOp::InvokeConstBool { scan_class, target_method, value, .. }
                    if scan_class.contains("LenovoServicePreferenceController")
                        && target_method == "isRowVersion"
                        && *value)
        }),
    ];
    assert_eq!(settings_ops.len(), 9, "the nine pinned settings ops");

    for (label, apks) in fixtures {
        let setup_hits: Vec<_> = setup_ops
            .iter()
            .map(|op| dex_landing_count(&apks[op.file()], op))
            .collect();
        let settings_hits: Vec<_> = settings_ops
            .iter()
            .map(|op| dex_landing_count(&apks[op.file()], op))
            .collect();
        eprintln!("{label} setup-wizard hits: {setup_hits:?}");
        eprintln!("{label} settings hits: {settings_hits:?}");
        let expected_setup = match label {
            ".063" => [1, 1, 1, 0, 0, 0, 0, 0, 0, 0],
            ".183" => [1, 1, 0, 1, 1, 1, 1, 1, 1, 1],
            _ => unreachable!(),
        };
        let expected_settings = match label {
            ".063" => [1, 0, 1, 1, 0, 1, 1, 1, 1],
            ".183" => [1, 1, 1, 1, 1, 0, 1, 1, 1],
            _ => unreachable!(),
        };
        assert_eq!(setup_hits, expected_setup, "{label} setup-wizard hits");
        assert_eq!(settings_hits, expected_settings, "{label} settings hits");
    }
}

/// Apply the three new User Experience suppression ops to pinned real
/// ZuiSettings APK fixtures. `.063` may be read directly from its system
/// image so the canonical firmware dump need not be copied or modified.
#[test]
fn zuisettings_user_experience_ops_land_on_supported_builds() {
    use sha2::{Digest, Sha256};

    let doc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let ops: Vec<_> = doc
        .ops
        .iter()
        .filter(|op| {
            matches!(
                op,
                DbpOp::MethodConstBool { class, method, .. }
                    if class == "Lcom/lenovo/settings/suggestion/UserExperienceSuggestionActivity;"
                        && method == "isSuggestionComplete"
            ) || matches!(
                op,
                DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/lenovo/settings/suggestion/UserExperienceSuggestionActivity;"
                        && method == "onCreate"
            ) || matches!(
                op,
                DbpOp::MethodCodeRedirect { class, method, .. }
                    if class == "Lcom/lenovo/settings/privacy/UserExperienceSwitchController;"
                        && method == "getAvailabilityStatus"
            )
        })
        .collect();
    assert_eq!(ops.len(), 4, "two build-pinned redirect donors");

    let mut fixtures = Vec::new();
    if let Ok(path) = std::env::var("DYNOBOX_ZUISETTINGS_APK") {
        fixtures.push((".063", std::fs::read(path).expect("read .063 ZuiSettings")));
    } else if let Ok(path) = std::env::var("DYNOBOX_ZUISETTINGS_SYSTEM_IMG") {
        let (apk, _, _) = read_file_from_ext4(
            std::path::Path::new(&path),
            "system/priv-app/ZuiSettings/ZuiSettings.apk",
        )
        .expect("read .063 system image")
        .expect("ZuiSettings.apk in .063 system image");
        fixtures.push((".063", apk));
    }
    if let Ok(path) = std::env::var("DYNOBOX_ZUISETTINGS_ZUXOS183_APK") {
        fixtures.push((".183", std::fs::read(path).expect("read .183 ZuiSettings")));
    }

    for (label, apk) in fixtures {
        let (expected_len, expected_digest, out_env) = match label {
            ".063" => (
                163_845_275usize,
                "B24D645809702109B9F9E8A4B79220F7290BC33C68C1C2F7230D092A82FE200E",
                "DYNOBOX_ZUISETTINGS_DEX_OUT",
            ),
            ".183" => (
                164_193_930usize,
                "C1D51003F93E8D954289ECF8FBBB9751B17176109D94159289BB93138FFE2ED9",
                "DYNOBOX_ZUISETTINGS_ZUXOS183_DEX_OUT",
            ),
            _ => unreachable!(),
        };
        assert_eq!(apk.len(), expected_len, "unexpected {label} APK size");
        let digest = Sha256::digest(&apk)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>();
        assert_eq!(digest, expected_digest, "unexpected {label} APK digest");
        let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("parse APK");
        let mut hits = [0usize; 4];
        let mut shared_body_rewrite_hits = 0usize;
        for entry in zip.entries.iter().filter(|entry| {
            entry.name.ends_with(".dex")
                && entry.compression_method == 0
                && !entry.uses_data_descriptor
                && !entry.is_zip64
                && entry.data_start + entry.compressed_size <= apk.len()
        }) {
            let original = &apk[entry.data_start..entry.data_start + entry.compressed_size];
            let mut shared_body_probe = original.to_vec();
            if force_method_return_int(
                &mut shared_body_probe,
                "Lcom/lenovo/settings/privacy/UserExperienceSwitchController;",
                "getAvailabilityStatus",
                "I",
                &[],
                3,
            )
            .unwrap()
            {
                shared_body_rewrite_hits += 1;
            }
            for (index, op) in ops.iter().enumerate() {
                let mut dex = original.to_vec();
                if apply_one_op(&mut dex, op).unwrap() {
                    hits[index] += 1;
                }
            }
            let mut patched = original.to_vec();
            let changed = ops
                .iter()
                .filter(|op| apply_one_op(&mut patched, op).unwrap())
                .count();
            if changed > 0
                && let Ok(out) = std::env::var(out_env)
            {
                crate::dex_util::recompute_dex_header_sums(&mut patched);
                std::fs::create_dir_all(&out).unwrap();
                std::fs::write(std::path::Path::new(&out).join(&entry.name), patched).unwrap();
            }
        }
        let expected_hits = match label {
            ".063" => [1, 1, 0, 1],
            ".183" => [1, 1, 1, 0],
            _ => unreachable!(),
        };
        assert_eq!(
            hits, expected_hits,
            "unexpected {label} User Experience hits"
        );
        assert_eq!(
            shared_body_rewrite_hits, 0,
            "{label} shared return-0 body must refuse in-place rewriting"
        );
    }
}

/// Land the unlocked region-gated rows (notification dots, media controls,
/// Wi-Fi band filter) on the real ZuiSettings dexes. Set
/// `DYNOBOX_ZUISETTINGS_DEX_DIR`.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUISETTINGS_DEX_DIR"]
fn bundled_unlock_region_rows_land_on_real_dex() {
    let dir = crate::test_fixtures::env("DYNOBOX_ZUISETTINGS_DEX_DIR");
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let targets = [
        "Lcom/android/settings/notification/BadgingNotificationPreferenceController;",
        "Lcom/android/settings/sound/MediaControlsParentPreferenceController;",
        "Lcom/lenovo/settings/wifi/WifiSelectBandChannelsController;",
    ];
    let dir = std::path::Path::new(&dir);
    let mut landed = vec![0usize; targets.len()];
    for name in [
        "classes.dex",
        "classes2.dex",
        "classes3.dex",
        "classes4.dex",
        "classes5.dex",
        "classes6.dex",
        "classes7.dex",
    ] {
        let Ok(mut dex) = std::fs::read(dir.join(name)) else {
            continue;
        };
        for (index, class) in targets.iter().enumerate() {
            let op = uc
                .ops
                .iter()
                .find(|op| {
                    matches!(op, DbpOp::MethodConstInt { class: c, method, value, .. }
                            if c == class && method == "getAvailabilityStatus" && *value == 0)
                })
                .unwrap_or_else(|| panic!("unlock-common must carry {class}"));
            if apply_one_op(&mut dex, op).unwrap() {
                landed[index] += 1;
            }
        }
    }
    assert_eq!(
        landed,
        vec![1, 1, 1],
        "each region-gated row must land exactly once"
    );
}

/// Land the APN editor unlock ops (the PRC `DISABLE_EDITOR` gate nop and
/// the `onCreate` read-only branch patch) on the real ZuiSettings dexes.
/// Set `DYNOBOX_ZUISETTINGS_DEX_DIR`.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUISETTINGS_DEX_DIR"]
fn bundled_unlock_apn_editor_lands_on_real_dex() {
    let dir = crate::test_fixtures::env("DYNOBOX_ZUISETTINGS_DEX_DIR");
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let gate = uc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodNop { class, method, .. }
                    if class == "Lcom/android/settings/network/apn/ApnEditor;"
                        && method == "disableFieldForRowandPrc")
        })
        .expect("unlock-common must carry the APN editor gate nop");
    let branch = uc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/android/settings/network/apn/ApnEditor;"
                        && method == "onCreate")
        })
        .expect("unlock-common must carry the APN editor onCreate patch");
    let dir = std::path::Path::new(&dir);
    let mut landed = [0usize; 2];
    for name in [
        "classes.dex",
        "classes2.dex",
        "classes3.dex",
        "classes4.dex",
        "classes5.dex",
        "classes6.dex",
        "classes7.dex",
    ] {
        let Ok(mut dex) = std::fs::read(dir.join(name)) else {
            continue;
        };
        for (index, op) in [gate, branch].into_iter().enumerate() {
            if apply_one_op(&mut dex, op).unwrap() {
                landed[index] += 1;
            }
        }
    }
    assert_eq!(
        landed,
        [1, 1],
        "the APN gate nop and the onCreate branch patch must each land once"
    );
}

/// The lighting-effect applied-app lists are region arrays: the three
/// `LightConfig` selections and the `LightSceneDataInitializer` default
/// must all read the framework ROW arrays so the lists match the ROW
/// build.
#[test]
fn bundled_debloat_light_row_lists_op_shape() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let picks: Vec<&DbpOp> = dc
            .ops
            .iter()
            .filter(|op| {
                matches!(op, DbpOp::MethodCodePatch { class, .. }
                    if class == "Lcom/lenovo/settings/light/data/config/LightConfig;"
                        || class == "Lcom/lenovo/settings/light/data/manager/LightSceneDataInitializer;")
            })
            .collect();
    assert_eq!(picks.len(), 3, "three lighting app-list ops");
    type ExpectedOp<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);
    let expected: [ExpectedOp; 3] = [
        (
            "getPresetAppList",
            "(Landroid/content/Context;Lcom/lenovo/settings/light/data/config/LightScene;)Ljava/util/Map;",
            &[
                ("60 02 ${prc_music:u16}", "60 02 ${row_music:u16}"),
                ("60 02 ${prc_video:u16}", "60 02 ${row_video:u16}"),
                ("60 02 ${prc_notif:u16}", "60 02 ${row_notif:u16}"),
            ],
        ),
        (
            "getGameAppList",
            "(Landroid/content/Context;)Ljava/util/Map;",
            &[("60 02 ${prc_game:u16}", "60 02 ${row_game:u16}")],
        ),
        (
            "initGameSceneData",
            "(Landroid/content/Context;)Lcom/lenovo/settings/light/data/model/GameSceneData;",
            &[("60 02 ${prc_game:u16}", "60 02 ${row_game:u16}")],
        ),
    ];
    for (method, proto, pairs) in expected {
        let op = picks
            .iter()
            .find(|op| matches!(op, DbpOp::MethodCodePatch { method: m, .. } if m == method))
            .unwrap_or_else(|| panic!("debloat-common must carry the {method} light op"));
        let DbpOp::MethodCodePatch {
            partition,
            file,
            proto: p,
            replacements,
            ..
        } = op
        else {
            unreachable!()
        };
        assert_eq!(partition, "system");
        assert_eq!(file, "system/priv-app/ZuiSettings/ZuiSettings.apk");
        assert_eq!(p, proto);
        let got: Vec<(&str, &str)> = replacements
            .iter()
            .map(|r| (r.from.as_str(), r.to.as_str()))
            .collect();
        assert_eq!(got, pairs, "{method} must select only the PRC arrays");
        assert!(replacements.iter().all(|r| r.expected == 1));
    }
}

/// Land the lighting-effect applied-app ops on the real ZuiSettings dexes.
/// Set `DYNOBOX_ZUISETTINGS_DEX_DIR`.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUISETTINGS_DEX_DIR"]
fn bundled_debloat_light_row_lists_land_on_real_dex() {
    let dir = crate::test_fixtures::env("DYNOBOX_ZUISETTINGS_DEX_DIR");
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let ops: Vec<&DbpOp> = ["getPresetAppList", "getGameAppList", "initGameSceneData"]
        .iter()
        .map(|method| {
            dc.ops
                .iter()
                .find(|op| matches!(op, DbpOp::MethodCodePatch { method: m, .. } if m == method))
                .unwrap_or_else(|| panic!("debloat-common must carry the {method} light op"))
        })
        .collect();
    let dir = std::path::Path::new(&dir);
    let mut landed = vec![0usize; ops.len()];
    for name in [
        "classes.dex",
        "classes2.dex",
        "classes3.dex",
        "classes4.dex",
        "classes5.dex",
        "classes6.dex",
        "classes7.dex",
    ] {
        let Ok(original) = std::fs::read(dir.join(name)) else {
            continue;
        };
        let mut patched = original.clone();
        for (index, op) in ops.iter().enumerate() {
            if apply_one_op(&mut patched, op).unwrap() {
                assert_eq!(name, "classes6.dex", "light ops live in classes6.dex");
                landed[index] += 1;
            }
        }
        if patched != original
            && let Ok(out) = std::env::var("DYNOBOX_ZUISETTINGS_DEX_OUT")
        {
            crate::dex_util::recompute_dex_header_sums(&mut patched);
            std::fs::create_dir_all(&out).expect("create dex out dir");
            std::fs::write(std::path::Path::new(&out).join(name), &patched)
                .expect("write patched dex");
        }
    }
    assert_eq!(
        landed,
        vec![1, 1, 1],
        "each lighting app-list op must land exactly once"
    );
}

/// Apply the merged debloat-settings ops (debloat-common + unlock-common)
/// to the real ZuiSettings dexes.
/// Set `DYNOBOX_ZUISETTINGS_DEX_DIR`; optionally
/// `DYNOBOX_ZUISETTINGS_DEX_OUT` to dump patched dexes for disassembly.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUISETTINGS_DEX_DIR"]
fn bundled_debloat_settings_land_on_real_dex() {
    let dir = crate::test_fixtures::env("DYNOBOX_ZUISETTINGS_DEX_DIR");
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let ops: Vec<&DbpOp> = dc
        .ops
        .iter()
        .chain(uc.ops.iter())
        .filter(|op| match op {
            DbpOp::MethodConstInt { class, .. } => {
                class.contains("TopLevelLenovoAccountPreferenceController")
                    || class.contains("TopLevelAccountEntryPreferenceController")
            }
            DbpOp::PreferenceControllerHide { .. } => true,
            DbpOp::MethodConstBool { class, .. } => {
                class == "Lcom/lenovo/settings/battery/ZuiChargingOptimization;"
                    || class == "Lcom/lenovo/settings/suggestion/UserExperienceSuggestionActivity;"
            }
            DbpOp::MethodCodePatch { class, .. } => {
                class == "Lcom/lenovo/settings/suggestion/UserExperienceSuggestionActivity;"
            }
            DbpOp::MethodCodeRedirect { class, .. } => {
                class == "Lcom/lenovo/settings/privacy/UserExperienceSwitchController;"
                    || class == "Lcom/lenovo/settings/sim/NetworkAccelerationController;"
            }
            DbpOp::InvokeConstBool { scan_class, .. } => {
                scan_class.contains("LenovoServicePreferenceController")
            }
            DbpOp::ResourceBool { resource, .. } => resource == "is_prc",
            _ => false,
        })
        .collect();
    assert_eq!(ops.len(), 12, "all twelve settings ops");
    let dir = std::path::Path::new(&dir);
    let mut landed = 0usize;
    let mut user_experience_landed = 0usize;
    let mut network_accelerate_landed = 0usize;
    for name in [
        "classes.dex",
        "classes2.dex",
        "classes3.dex",
        "classes4.dex",
        "classes5.dex",
        "classes6.dex",
    ] {
        let Ok(mut dex) = std::fs::read(dir.join(name)) else {
            continue;
        };
        let mut modified = false;
        for op in &ops {
            if apply_one_op(&mut dex, op).unwrap() {
                landed += 1;
                if matches!(
                    op,
                    DbpOp::PreferenceControllerHide { class, preference_key, preference_field, .. }
                        if class
                            == "Lcom/lenovo/settings/privacy/UserExperienceSwitchController;"
                            && preference_key == "user_experience"
                            && preference_field == "mUserExperience"
                ) {
                    user_experience_landed += 1;
                }
                if matches!(
                    op,
                    DbpOp::MethodCodeRedirect { class, .. }
                        if class
                            == "Lcom/lenovo/settings/sim/NetworkAccelerationController;"
                ) {
                    network_accelerate_landed += 1;
                }
                modified = true;
            }
        }
        if modified {
            crate::dex_util::recompute_dex_header_sums(&mut dex);
            if let Ok(out) = std::env::var("DYNOBOX_ZUISETTINGS_DEX_OUT") {
                std::fs::write(std::path::Path::new(&out).join(name), &dex).unwrap();
            }
        }
    }
    assert_eq!(
        user_experience_landed, 1,
        "UserExperienceSwitchController visibility override should land exactly once"
    );
    assert_eq!(
        network_accelerate_landed, 1,
        "NetworkAccelerationController redirect should land exactly once"
    );
    assert_eq!(
        landed, 9,
        "nine build-compatible merged settings ops should land \
             (SideSheetDialog donor and isRowVersion site are absent in this build)"
    );
}

/// Apply the debloat-wuji bootanimation op to a COPY of the real
/// bootanimation.zip. Set `DYNOBOX_BOOTANIM_ZIP` to the copy path (never
/// the source tree); optionally `DYNOBOX_BOOTANIM_OUT` to keep the patched
/// copy for out-of-band inspection.
#[test]
#[ignore = "fixture: set DYNOBOX_BOOTANIM_ZIP"]
fn zip_entry_replace_lands_on_real_bootanimation() {
    let path = crate::test_fixtures::env("DYNOBOX_BOOTANIM_ZIP");
    let doc = load_dbp(&patches_dir().join("debloat-wuji.dbp")).unwrap();
    let op = doc
        .ops
        .iter()
        .find(|op| matches!(op, DbpOp::ZipEntryReplace { .. }))
        .expect("debloat-wuji bootanimation op");
    let DbpOp::ZipEntryReplace {
        entries, payload, ..
    } = op
    else {
        panic!("debloat-wuji must carry the zip_entry_replace op");
    };
    let template = parse_code_template(payload).expect("payload must be hex");
    assert_eq!(template.bytes.len(), 69);
    let mut bytes = std::fs::read(&path).expect("read bootanimation copy");
    let before = bytes.clone();
    assert!(force_zip_entry_replace(&mut bytes, entries, &template.bytes).unwrap());
    assert_eq!(bytes.len(), before.len(), "archive length must not change");
    let layout = parse_zip_central_directory(&bytes).expect("patched zip parses");
    let before_layout = parse_zip_central_directory(&before).expect("pristine zip parses");
    assert_eq!(layout.entries.len(), before_layout.entries.len());
    for name in entries {
        let entry = layout
            .entries
            .iter()
            .find(|e| e.name == *name)
            .expect("target present after patch");
        let data = &bytes[entry.data_start..entry.data_start + entry.compressed_size];
        assert_eq!(&data[..template.bytes.len()], template.bytes.as_slice());
        assert!(data[template.bytes.len()..].iter().all(|&b| b == 0));
        let expected_crc = crc32_ieee(data);
        let read_crc =
            |off: usize| u32::from_le_bytes(bytes[off..off + 4].try_into().expect("crc range"));
        assert_eq!(read_crc(entry.local_header_crc_offset), expected_crc);
        assert_eq!(read_crc(entry.cd_crc_offset), expected_crc);
    }
    // Entries outside the target list are byte-identical to pristine.
    for entry in &layout.entries {
        if entries.iter().any(|name| name == &entry.name) {
            continue;
        }
        let pristine = before_layout
            .entries
            .iter()
            .find(|e| e.name == entry.name)
            .expect("untouched entry present before");
        assert_eq!(
            entry.compressed_size, pristine.compressed_size,
            "untouched entry {} changed size",
            entry.name
        );
        assert_eq!(
            &bytes[entry.data_start..entry.data_start + entry.compressed_size],
            &before[pristine.data_start..pristine.data_start + pristine.compressed_size],
            "untouched entry {} changed data",
            entry.name
        );
    }
    if let Ok(out) = std::env::var("DYNOBOX_BOOTANIM_OUT") {
        std::fs::write(&out, &bytes).expect("write patched copy");
    }
}

/// Apply the bundled layout_collapse / layout_background ops to the real
/// ZuiSecurity APK. Set `DYNOBOX_ZUISECURITY_APK`; optionally
/// `DYNOBOX_AXML_OUT` to dump per-op patched APKs for disassembly.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUISECURITY_APK"]
fn axml_ops_land_on_real_apk() {
    let path = crate::test_fixtures::env("DYNOBOX_ZUISECURITY_APK");
    let doc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let apk = std::fs::read(&path).expect("read apk");
    for (i, op) in doc.ops.iter().enumerate() {
        let landed = match op {
            DbpOp::LayoutCollapse {
                file,
                node_id,
                expected,
                ..
            } if file == "system/priv-app/ZuiSecurity/ZuiSecurity.apk" => {
                let mut b = apk.clone();
                let hit = force_axml_collapse(&mut b, *node_id as u32, *expected).unwrap();
                if hit {
                    if let Ok(out) = std::env::var("DYNOBOX_AXML_OUT") {
                        std::fs::write(std::path::Path::new(&out).join(format!("op{i}.apk")), &b)
                            .unwrap();
                    }
                }
                hit
            }
            DbpOp::LayoutBackground {
                file,
                node_id,
                drawable,
                expected,
                ..
            } if file == "system/priv-app/ZuiSecurity/ZuiSecurity.apk" => {
                let mut b = apk.clone();
                let hit =
                    force_axml_background(&mut b, *node_id as u32, *drawable as u32, *expected)
                        .unwrap();
                if hit {
                    if let Ok(out) = std::env::var("DYNOBOX_AXML_OUT") {
                        std::fs::write(std::path::Path::new(&out).join(format!("op{i}.apk")), &b)
                            .unwrap();
                    }
                }
                hit
            }
            _ => continue,
        };
        eprintln!("op[{i}] landed={landed}");
        assert!(landed, "axml op[{i}] must land");
    }
}

/// Land the merged telephony ops (debloat-common + fix-common) on the real
/// ZuiTelecom/ZuiDialer/ZuiContacts/ZuiMessage/ZuiCallSettings dex dumps.
/// Set `DYNOBOX_ZUITELE_DEX_DIR`,
/// `DYNOBOX_ZUIDIALER_DEX_DIR`, `DYNOBOX_ZUICONTACTS_DEX_DIR`,
/// `DYNOBOX_ZUIMESSAGE_DEX_DIR`, `DYNOBOX_ZUICALLSETTINGS_DEX_DIR` to
/// directories holding the extracted STORED `classes*.dex` (each check is
/// skipped when its env var is unset); set `DYNOBOX_TELEPHONY_DEX_OUT` to
/// a directory to dump every patched dex.
#[test]
fn bundled_debloat_telephony_land_on_real_dex() {
    fn find_op<'a>(doc: &'a DbpDocument, what: &str, pred: impl Fn(&DbpOp) -> bool) -> &'a DbpOp {
        doc.ops
            .iter()
            .find(|op| pred(op))
            .unwrap_or_else(|| panic!("missing {what}"))
    }

    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let cases: [(&str, Vec<&DbpOp>, usize); 5] = [
        (
            "DYNOBOX_ZUITELE_DEX_DIR",
            vec![find_op(&dc, "ZuiTelecom ted bind nop", |op| {
                matches!(op, DbpOp::MethodNop { file, class, method, .. }
                        if file == "system/priv-app/ZuiTelecom/ZuiTelecom.apk"
                            && class == "Lcom/ted/number/TedServiceHelper;"
                            && method == "bindService")
            })],
            1,
        ),
        (
            "DYNOBOX_ZUIDIALER_DEX_DIR",
            vec![
                find_op(&dc, "ZuiDialer ted bind nop", |op| {
                    matches!(op, DbpOp::MethodNop { file, class, method, .. }
                            if file == "system/priv-app/ZuiDialer/ZuiDialer.apk"
                                && class == "Ls5/a;"
                                && method == "f")
                }),
                find_op(&dc, "ZuiDialer mark-number toggle", |op| {
                    matches!(op, DbpOp::MethodConstBool { file, class, method, .. }
                            if file == "system/priv-app/ZuiDialer/ZuiDialer.apk"
                                && class == "Lm2/h;"
                                && method == "a")
                }),
            ],
            2,
        ),
        (
            "DYNOBOX_ZUICONTACTS_DEX_DIR",
            vec![find_op(&dc, "ZuiContacts ted bind nop", |op| {
                matches!(op, DbpOp::MethodNop { file, class, method, .. }
                        if file == "system/priv-app/ZuiContacts/ZuiContacts.apk"
                            && class == "Ld1/a;"
                            && method == "f")
            })],
            1,
        ),
        (
            "DYNOBOX_ZUIMESSAGE_DEX_DIR",
            vec![
                find_op(&dc, "ZuiMessage ted bind nop", |op| {
                    matches!(op, DbpOp::MethodNop { file, class, method, .. }
                            if file == "system/priv-app/ZuiMessage/ZuiMessage.apk"
                                && class == "Lcom/ted/number/TedServiceHelper;"
                                && method == "bindService")
                }),
                find_op(&fc, "ZuiMessage preference-cast patch", |op| {
                    matches!(op, DbpOp::MethodCodePatch { symbols, .. }
                            if symbols.iter().any(|symbol| symbol.name() == "zui_preference"))
                }),
                find_op(&fc, "ZuiMessage preference-disable patch", |op| {
                    matches!(op, DbpOp::MethodCodePatch { symbols, .. }
                            if symbols.iter().any(|symbol| symbol.name() == "set_enabled"))
                }),
                find_op(&fc, "ZuiMessage removePreference nop", |op| {
                    matches!(op, DbpOp::NopInvoke { scan_class, target_method, .. }
                            if scan_class
                                == "Lcom/android/messaging/ui/appsettings/PerSubscriptionSettingsActivity$PerSubscriptionSettingsFragment;"
                                && target_method == "removePreference")
                }),
            ],
            4,
        ),
        (
            "DYNOBOX_ZUICALLSETTINGS_DEX_DIR",
            vec![
                find_op(&dc, "ZuiCallSettings isEnableMarkNumber op", |op| {
                    matches!(op, DbpOp::MethodConstBool { class, method, .. }
                            if class == "Lcom/zui/callsettings/OperatorFunctionUtil;"
                                && method == "isEnableMarkNumber")
                }),
                find_op(&dc, "ZuiCallSettings setEnableMarkNumber nop", |op| {
                    matches!(op, DbpOp::MethodNop { class, method, .. }
                            if class == "Lcom/zui/callsettings/OperatorFunctionUtil;"
                                && method == "setEnableMarkNumber")
                }),
                find_op(&dc, "ZuiCallSettings compat mark-number hide", |op| {
                    matches!(op, DbpOp::MethodCodePatch { class, method, replacements, .. }
                            if class == "Lcom/zui/callsettings/appcompat/AdvancedCallSetingsFragmentCompat;"
                                && method == "onCreate"
                                && replacements.len() == 1
                                && replacements[0].from.contains("71 10 f9 a9"))
                }),
            ],
            3,
        ),
    ];
    for (var, ops, expected) in cases {
        let Ok(dir) = std::env::var(var) else {
            continue;
        };
        let dir = std::path::Path::new(&dir);
        let mut landed = 0usize;
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().and_then(|e| e.to_str()) != Some("dex") {
                continue;
            }
            let Ok(mut dex) = std::fs::read(&path) else {
                continue;
            };
            let mut modified = false;
            for op in &ops {
                if apply_one_op(&mut dex, op).unwrap() {
                    landed += 1;
                    modified = true;
                }
            }
            if modified {
                crate::dex_util::recompute_dex_header_sums(&mut dex);
                if let Ok(out) = std::env::var("DYNOBOX_TELEPHONY_DEX_OUT") {
                    std::fs::create_dir_all(&out).expect("create telephony dex out dir");
                    let case = var
                        .trim_start_matches("DYNOBOX_")
                        .trim_end_matches("_DEX_DIR")
                        .to_lowercase();
                    let name = format!(
                        "{case}_{}",
                        path.file_name().expect("dex file name").to_string_lossy()
                    );
                    std::fs::write(std::path::Path::new(&out).join(name), &dex)
                        .expect("write patched dex");
                }
            }
        }
        assert_eq!(landed, expected, "{var} should land {expected} op(s)");
    }
}

/// Land the unlock-common `DolbySwitchPreferenceController.updateState`
/// branch nop on the real ZuiSettings dex. Set `DYNOBOX_ZUISETTINGS_DEX_DIR`
/// to the extracted STORED dex dir.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUISETTINGS_DEX_DIR"]
fn bundled_allow_dolby_atmos_off_lands_on_real_dex() {
    let dir = crate::test_fixtures::env("DYNOBOX_ZUISETTINGS_DEX_DIR");
    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let op = doc
        .ops
        .iter()
        .find(|op| {
            matches!(
                op,
                DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/lenovo/settings/sound/dolby/DolbySwitchPreferenceController;"
                        && method == "updateState"
            )
        })
        .expect("unlock-common Dolby updateState op");
    let dir = std::path::Path::new(&dir);
    let mut landed = 0usize;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("dex") {
            continue;
        }
        let Ok(mut dex) = std::fs::read(&path) else {
            continue;
        };
        if apply_one_op(&mut dex, op).unwrap() {
            landed += 1;
            crate::dex_util::recompute_dex_header_sums(&mut dex);
        }
    }
    assert_eq!(landed, 1, "updateState branch nop should land exactly once");
}

/// The deduplicated-code-item guard: forcing the "Service hotline"
/// `LenovoServicePreferenceController.getAvailabilityStatus()` (a trivial
/// `return 0` R8-shared with `ImmutableMap.isHashCodeFast():Z`) must be
/// REFUSED, not corrupt the shared item. Set `DYNOBOX_ZUISETTINGS_APK`.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUISETTINGS_APK"]
fn shared_code_item_guard_refuses_deduped_getavailability() {
    let path = crate::test_fixtures::env("DYNOBOX_ZUISETTINGS_APK");
    let op = DbpOp::MethodConstInt {
        partition: "system".into(),
        file: "system/priv-app/ZuiSettings/ZuiSettings.apk".into(),
        class: "Lcom/lenovo/settings/deviceinfo/controller/LenovoServicePreferenceController;"
            .into(),
        method: "getAvailabilityStatus".into(),
        proto: "()I".into(),
        value: 3,
    };
    let apk = std::fs::read(&path).expect("read apk");
    let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
    let mut hits = 0usize;
    for e in zip.entries.iter().filter(|e| {
        e.name.ends_with(".dex")
            && e.compression_method == 0
            && !e.uses_data_descriptor
            && !e.is_zip64
            && e.data_start + e.compressed_size <= apk.len()
    }) {
        let mut dex = apk[e.data_start..e.data_start + e.compressed_size].to_vec();
        if apply_one_op(&mut dex, &op).unwrap() {
            hits += 1;
        }
    }
    assert_eq!(hits, 0, "a shared/deduped code item must not be rewritten");
}

/// Apply the bundled show-google-lens dex ops to the real ZuiCamera
/// dexes. Set `DYNOBOX_ZUICAMERA_DEX_DIR`; optionally
/// `DYNOBOX_ZUICAMERA_DEX_OUT` to dump patched dexes for disassembly.
/// The third op (`resource_dimen`) targets resources.arsc, not a dex, so
/// it is a no-op here and covered by the arsc test below.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUICAMERA_DEX_DIR"]
fn bundled_show_google_lens_lands_on_real_dex() {
    let dir = crate::test_fixtures::env("DYNOBOX_ZUICAMERA_DEX_DIR");
    let doc = load_dbp(&patches_dir().join("show-google-lens.dbp")).unwrap();
    let dir = std::path::Path::new(&dir);
    let mut landed = 0usize;
    for name in ["classes.dex", "classes2.dex", "classes3.dex"] {
        let Ok(mut dex) = std::fs::read(dir.join(name)) else {
            continue;
        };
        let mut modified = false;
        for op in &doc.ops {
            if apply_one_op(&mut dex, op).unwrap() {
                landed += 1;
                modified = true;
            }
        }
        if modified {
            crate::dex_util::recompute_dex_header_sums(&mut dex);
            if let Ok(out) = std::env::var("DYNOBOX_ZUICAMERA_DEX_OUT") {
                std::fs::write(std::path::Path::new(&out).join(name), &dex).unwrap();
            }
        }
    }
    assert_eq!(landed, 2, "both show-google-lens dex ops should land");
}

/// Apply the show-google-lens `resource_dimen` op to a real ZuiCamera
/// `resources.arsc` (STORED APK entry, extract it verbatim). Set
/// `DYNOBOX_ZUICAMERA_ARSC`; optionally `DYNOBOX_ZUICAMERA_ARSC_OUT` to
/// dump the patched arsc.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUICAMERA_ARSC"]
fn bundled_show_google_lens_dimen_lands_on_real_arsc() {
    let path = crate::test_fixtures::env("DYNOBOX_ZUICAMERA_ARSC");
    let mut arsc = std::fs::read(&path).unwrap();
    // Stock value is 2.25dp — a compiled dimension (fractional, radix != 0).
    let before = arsc_raw_value(&arsc, "google_lens_button_padding")
        .unwrap()
        .expect("google_lens_button_padding must exist");
    assert_eq!(before.0, TYPE_DIMENSION, "stock value must be a dimension");
    assert!(
        patch_resources_arsc_dimen(&mut arsc, "google_lens_button_padding", 9).unwrap(),
        "resource_dimen op should land"
    );
    // 9dp integer dimension = (9 << 8) | COMPLEX_UNIT_DIP.
    assert_eq!(
        arsc_raw_value(&arsc, "google_lens_button_padding").unwrap(),
        Some((TYPE_DIMENSION, 0x0000_0901))
    );
    if let Ok(out) = std::env::var("DYNOBOX_ZUICAMERA_ARSC_OUT") {
        std::fs::write(&out, &arsc).unwrap();
    }
}

/// Apply the debloat-common PenService `resource_bool` op to a real
/// PenService `resources.arsc` (STORED APK entry, extract it verbatim).
/// Set `DYNOBOX_PENSERVICE_ARSC`; optionally `DYNOBOX_PENSERVICE_ARSC_OUT`
/// to dump the patched arsc.
#[test]
#[ignore = "fixture: set DYNOBOX_PENSERVICE_ARSC"]
fn bundled_debloat_settings_penservice_bool_lands_on_real_arsc() {
    let path = crate::test_fixtures::env("DYNOBOX_PENSERVICE_ARSC");
    let doc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let op = doc
        .ops
        .iter()
        .find(|op| matches!(op, DbpOp::ResourceBool { .. }))
        .expect("debloat-common must carry the PenService resource_bool op");
    let DbpOp::ResourceBool {
        file,
        resource,
        value,
        ..
    } = op
    else {
        unreachable!()
    };
    assert_eq!(file, "system/priv-app/PenService/PenService.apk");
    assert_eq!(resource, "is_prc");
    assert!(!*value, "the pen-settings market footer must be hidden");
    let mut arsc = std::fs::read(&path).unwrap();
    // Stock value is `true`: the eight pen settings layouts gate their
    // market footer on this flag and nothing else in the build reads it.
    let before = arsc_raw_value(&arsc, resource)
        .unwrap()
        .expect("is_prc must exist");
    assert_eq!(before.0, TYPE_INT_BOOLEAN, "stock value must be a boolean");
    assert_ne!(before.1, 0, "stock is_prc must be true");
    assert!(
        patch_resources_arsc_bool(&mut arsc, resource, *value).unwrap(),
        "resource_bool op should land"
    );
    assert_eq!(
        arsc_raw_value(&arsc, resource).unwrap(),
        Some((TYPE_INT_BOOLEAN, 0))
    );
    if let Ok(out) = std::env::var("DYNOBOX_PENSERVICE_ARSC_OUT") {
        std::fs::write(&out, &arsc).unwrap();
    }
}

/// Apply the unlock-common quick-kill op to the real ZuiMemCleanerConfig
/// XML. Set `DYNOBOX_ZMC_XML` to the extracted file path.
#[test]
#[ignore = "fixture: set DYNOBOX_ZMC_XML"]
fn bundled_disable_quick_kill_lands_on_real_xml() {
    let path = crate::test_fixtures::env("DYNOBOX_ZMC_XML");
    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let op = doc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::TextReplace { file, .. }
                    if file == "system/etc/ZuiMemCleanerConfig.xml")
        })
        .expect("unlock-common quick-kill op");
    let DbpOp::TextReplace { from, to, all, .. } = op else {
        panic!("unlock-common quick-kill op must be text_replace");
    };
    let mut bytes = std::fs::read(&path).unwrap();
    let before_len = bytes.len();
    let occurrences = bytes
        .windows(from.len())
        .filter(|w| *w == from.as_bytes())
        .count();
    let count = patch_text_replacement(&mut bytes, from.as_bytes(), to.as_bytes(), *all);
    assert_eq!(count, occurrences, "must replace every match");
    assert_eq!(
        count, 10,
        "TB322 ZuiMemCleanerConfig has 10 use_quick_kill blocks"
    );
    assert_eq!(bytes.len(), before_len, "swap must be size-preserving");
    assert!(
        memmem::find(&bytes, from.as_bytes()).is_none(),
        "no Value=\"true\" occurrence should remain"
    );
}

/// The click-time `setSelectedView` nop lands in exactly one ZuiSecurity
/// dex. Set `DYNOBOX_ZUISECURITY_DEX_DIR`; optionally
/// `DYNOBOX_ZUISECURITY_DEX_OUT` to dump the patched dex for disassembly.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUISECURITY_DEX_DIR"]
fn bundled_selection_nop_lands_on_real_dex() {
    let dir = crate::test_fixtures::env("DYNOBOX_ZUISECURITY_DEX_DIR");
    let doc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let op = doc
        .ops
        .iter()
        .find(|o| {
            matches!(
                o,
                DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/zui/safecenter/ui/MainNavigationActivity;"
                        && method == "onClick"
            )
        })
        .expect("selection nop op");
    let dir = std::path::Path::new(&dir);
    let mut landed = 0usize;
    for name in [
        "classes.dex",
        "classes2.dex",
        "classes3.dex",
        "classes4.dex",
    ] {
        let Ok(mut dex) = std::fs::read(dir.join(name)) else {
            continue;
        };
        if apply_one_op(&mut dex, op).unwrap() {
            landed += 1;
            crate::dex_util::recompute_dex_header_sums(&mut dex);
            if let Ok(out) = std::env::var("DYNOBOX_ZUISECURITY_DEX_OUT") {
                std::fs::write(std::path::Path::new(&out).join(name), &dex).unwrap();
            }
        }
    }
    assert_eq!(landed, 1, "selection nop should land in exactly one dex");
}

/// Every setup-wizard op lands in exactly one dex of its real APK;
/// the LenovoID redirect covers all ten EasySync launch continuations
/// (nine source-action loads, with one shared across two branches). Set
/// `DYNOBOX_ZUISETUPWIZARD_APK`, `DYNOBOX_ZUISETTINGS_APK`, and/or
/// `DYNOBOX_LENOVOID_APK` to exercise the corresponding target.
#[test]

fn debloat_setupwizard_ops_land_on_real_apk() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let setup_ops: Vec<&DbpOp> = dc
        .ops
        .iter()
        .chain(uc.ops.iter())
        .filter(|op| match op {
            DbpOp::InvokeConstBool {
                scan_class,
                scan_method,
                ..
            } => {
                scan_class.contains("ZuiUtils")
                    || scan_class.contains("CompleteLandActivity")
                    || (scan_class.contains("DeviceActivationForWifiActivity")
                        && scan_method.as_deref() == Some("startPrivacySettingsActivity"))
            }
            DbpOp::FieldConstBool { scan_class, .. } => {
                scan_class.contains("DeviceActivationForWifiActivity")
            }
            DbpOp::IntentActionBroadcast { .. } | DbpOp::MethodBroadcastFinish { .. } => true,
            DbpOp::MethodCodePatch { class, .. } => {
                class == "Lcom/zui/setupwizard/PrivacyAndSettingActivity;"
            }
            _ => false,
        })
        .collect();
    assert_eq!(setup_ops.len(), 10, "all ten setup-wizard ops must parse");
    let targets = [
        (
            "system/priv-app/ZUISetupWizardExtPRC/ZUISetupWizardExtPRC.apk",
            "DYNOBOX_ZUISETUPWIZARD_APK",
        ),
        (
            "system/priv-app/ZuiSettings/ZuiSettings.apk",
            "DYNOBOX_ZUISETTINGS_APK",
        ),
        (
            "system/priv-app/LenovoID/LenovoID.apk",
            "DYNOBOX_LENOVOID_APK",
        ),
    ];

    for (file, env_name) in targets {
        let Ok(path) = std::env::var(env_name) else {
            continue;
        };
        let apk = std::fs::read(&path).expect("read apk");
        let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
        let dex_entries: Vec<_> = zip
            .entries
            .iter()
            .filter(|e| {
                e.name.ends_with(".dex")
                    && e.compression_method == 0
                    && !e.uses_data_descriptor
                    && !e.is_zip64
                    && e.data_start + e.compressed_size <= apk.len()
            })
            .collect();
        let ops: Vec<&DbpOp> = setup_ops
            .iter()
            .filter(|op| op.file() == file)
            .copied()
            .collect();
        assert!(!ops.is_empty(), "{file} must have bundled ops");
        if file == "system/priv-app/ZUISetupWizardExtPRC/ZUISetupWizardExtPRC.apk" {
            let complete_methods: BTreeSet<_> = ops
                .iter()
                .filter_map(|op| match op {
                    DbpOp::InvokeConstBool {
                        scan_class,
                        scan_method,
                        target_class,
                        target_method,
                        ..
                    } if scan_class == "Lcom/zui/setupwizard/CompleteLandActivity;"
                        && target_class == "Lcom/zui/setupwizard/common/AppHelper;"
                        && target_method == "isSupportCCS" =>
                    {
                        scan_method.as_deref()
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(
                complete_methods,
                BTreeSet::from(["onCreate", "onEnterEnd"]),
                "both complete-screen lifecycle gates must be patched"
            );
        }
        let mut user_experience_variant_hits = 0usize;
        for op in ops {
            let mut dex_hits = 0usize;
            let mut redirect_sites = 0usize;
            let mut field_sites = 0usize;
            let mut entry_skip_sites = 0usize;
            let mut complete_invoke_sites = 0usize;
            let mut complete_invoke_dex_hits = 0usize;
            for e in &dex_entries {
                let original = &apk[e.data_start..e.data_start + e.compressed_size];
                let mut dex = original.to_vec();
                if apply_one_op(&mut dex, op).unwrap() {
                    dex_hits += 1;
                }
                if let DbpOp::IntentActionBroadcast {
                    from_action,
                    to_action,
                    ..
                } = op
                {
                    let mut count_dex = original.to_vec();
                    redirect_sites +=
                        redirect_intent_action_to_broadcast(&mut count_dex, from_action, to_action)
                            .unwrap();
                    assert_eq!(
                            redirect_intent_action_to_broadcast(
                                &mut count_dex,
                                from_action,
                                to_action,
                            )
                            .unwrap(),
                            0,
                            "redirect must be idempotent"
                        );
                }
                if let DbpOp::FieldConstBool {
                    scan_class,
                    scan_method,
                    target_class,
                    target_field,
                    value,
                    ..
                } = op
                {
                    let mut count_dex = original.to_vec();
                    field_sites += force_field_const_bool(
                        &mut count_dex,
                        scan_class,
                        scan_method.as_deref(),
                        target_class,
                        target_field,
                        *value,
                    )
                    .unwrap();
                }
                if let DbpOp::InvokeConstBool {
                    scan_class,
                    scan_method,
                    target_class,
                    target_method,
                    proto,
                    value,
                    ..
                } = op
                    && scan_class == "Lcom/zui/setupwizard/CompleteLandActivity;"
                    && target_class == "Lcom/zui/setupwizard/common/AppHelper;"
                    && target_method == "isSupportCCS"
                {
                    let (ret, params) = parse_method_descriptor(proto).unwrap();
                    let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
                    let mut count_dex = original.to_vec();
                    let before_len = count_dex.len();
                    let sites = force_invoke_const_bool(
                        &mut count_dex,
                        scan_class,
                        scan_method.as_deref(),
                        target_class,
                        target_method,
                        &ret,
                        &param_refs,
                        *value,
                    )
                    .unwrap();
                    complete_invoke_sites += sites;
                    if sites > 0 {
                        complete_invoke_dex_hits += 1;
                    }
                    assert_eq!(
                        count_dex.len(),
                        before_len,
                        "complete-screen rewrite must preserve dex length"
                    );
                    assert_eq!(
                        force_invoke_const_bool(
                            &mut count_dex,
                            scan_class,
                            scan_method.as_deref(),
                            target_class,
                            target_method,
                            &ret,
                            &param_refs,
                            *value,
                        )
                        .unwrap(),
                        0,
                        "complete-screen rewrite must have zero hits on second application"
                    );
                }
                if let DbpOp::MethodBroadcastFinish {
                    class,
                    method,
                    proto,
                    super_class,
                    action,
                    ..
                } = op
                {
                    let (ret, params) = parse_method_descriptor(proto).unwrap();
                    let param_refs: Vec<&str> = params.iter().map(String::as_str).collect();
                    let mut count_dex = original.to_vec();
                    if force_method_broadcast_finish(
                        &mut count_dex,
                        class,
                        method,
                        &ret,
                        &param_refs,
                        super_class,
                        action,
                    )
                    .unwrap()
                    {
                        entry_skip_sites += 1;
                    }
                    // idempotent-ish: second apply should still succeed (rewrites same body)
                    assert!(
                        force_method_broadcast_finish(
                            &mut count_dex,
                            class,
                            method,
                            &ret,
                            &param_refs,
                            super_class,
                            action,
                        )
                        .unwrap()
                    );
                }
            }
            if matches!(
                op,
                DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/zui/setupwizard/PrivacyAndSettingActivity;"
                        && method == "initView"
            ) {
                assert!(
                    dex_hits <= 1,
                    "a pinned row variant may land in at most one dex"
                );
                user_experience_variant_hits += dex_hits;
                continue;
            }
            assert_eq!(
                dex_hits, 1,
                "{file} op must land in exactly one dex: {op:?}"
            );
            if matches!(op, DbpOp::IntentActionBroadcast { .. }) {
                assert_eq!(
                    redirect_sites, 10,
                    "all LenovoID EasySync launches redirect"
                );
            }
            if matches!(op, DbpOp::FieldConstBool { .. }) {
                assert_eq!(field_sites, 1, "the Wi-Fi network gate has one field read");
            }
            if matches!(
                op,
                DbpOp::InvokeConstBool { scan_class, target_class, target_method, .. }
                    if scan_class == "Lcom/zui/setupwizard/CompleteLandActivity;"
                        && target_class == "Lcom/zui/setupwizard/common/AppHelper;"
                        && target_method == "isSupportCCS"
            ) {
                assert_eq!(
                    complete_invoke_sites, 1,
                    "complete-screen lifecycle op must rewrite exactly one invocation"
                );
                assert_eq!(
                    complete_invoke_dex_hits, 1,
                    "complete-screen lifecycle op must land in exactly one dex"
                );
            }
            if matches!(op, DbpOp::MethodBroadcastFinish { .. }) {
                assert_eq!(
                    entry_skip_sites, 1,
                    "PsLoginWizardActivity.onCreate rewrites once"
                );
            }
        }
        if file == "system/priv-app/ZUISetupWizardExtPRC/ZUISetupWizardExtPRC.apk" {
            assert_eq!(
                user_experience_variant_hits, 1,
                "exactly one pinned User Experience row variant must land"
            );
        }
    }
}

/// Land the unlock-common translator country-code pin on the real
/// LeVoiceCaptionApp. Set `DYNOBOX_LEVOICECAPTION_APK`; optionally set
/// `DYNOBOX_LEVOICECAPTION_DEX_OUT` to dump the patched dex for
/// disassembly.
#[test]
#[ignore = "fixture: set DYNOBOX_LEVOICECAPTION_APK"]
fn unlock_wifi_country_code_op_lands_on_real_levoice_apk() {
    let path = crate::test_fixtures::env("DYNOBOX_LEVOICECAPTION_APK");
    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let op = doc
        .ops
        .iter()
        .find(|op| matches!(op, DbpOp::MethodConstString { .. }))
        .expect("unlock-common must carry the translator country-code op");
    let apk = std::fs::read(&path).expect("read apk");
    let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
    let mut hits = 0usize;
    for entry in zip.entries.iter().filter(|e| {
        e.name.ends_with(".dex")
            && e.compression_method == 0
            && !e.uses_data_descriptor
            && !e.is_zip64
            && e.data_start + e.compressed_size <= apk.len()
    }) {
        let original = &apk[entry.data_start..entry.data_start + entry.compressed_size];
        let mut dex = original.to_vec();
        if apply_one_op(&mut dex, op).unwrap() {
            hits += 1;
            assert_eq!(dex.len(), original.len(), "patch must preserve dex length");
            if let Ok(out_dir) = std::env::var("DYNOBOX_LEVOICECAPTION_DEX_OUT") {
                crate::dex_util::recompute_dex_header_sums(&mut dex);
                std::fs::create_dir_all(&out_dir).expect("create dex out dir");
                std::fs::write(std::path::Path::new(&out_dir).join(&entry.name), &dex)
                    .expect("write patched dex");
            }
        }
    }
    assert_eq!(hits, 1, "country-code pin must land in exactly one dex");
}

/// Land the debloat-common Game Assistant feature-key op (the WeChat, QQ
/// and network-acceleration WUJI tiles repointed at `key_floating_info`) on
/// the real ZuiGameHelper APK. Set `DYNOBOX_GAMEHELPER_APK`; optionally set
/// `DYNOBOX_GAMEHELPER_DEX_OUT` to dump the patched dex for disassembly.
#[test]
#[ignore = "fixture: set DYNOBOX_GAMEHELPER_APK"]
fn bundled_debloat_gamehelper_lands_on_real_apk() {
    let path = crate::test_fixtures::env("DYNOBOX_GAMEHELPER_APK");
    let doc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let op = doc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, .. }
                    if class.contains("FeaturesBaseOnRomKt"))
        })
        .expect("debloat-common must carry the Game Helper feature-key op");
    let apk = std::fs::read(&path).expect("read apk");
    let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
    let entries: Vec<_> = zip
        .entries
        .iter()
        .filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= apk.len()
        })
        .collect();

    let mut landed = Vec::new();
    for entry in entries {
        let original = &apk[entry.data_start..entry.data_start + entry.compressed_size];
        let mut dex = original.to_vec();
        if apply_one_op(&mut dex, op).unwrap() {
            assert_eq!(dex.len(), original.len(), "patch must preserve dex length");
            landed.push((entry.name.clone(), dex));
        }
    }
    assert_eq!(landed.len(), 1, "the feature-key op must land in one dex");
    let (name, mut dex) = landed.pop().expect("one dex carries the feature-key op");
    if let Ok(out_dir) = std::env::var("DYNOBOX_GAMEHELPER_DEX_OUT") {
        crate::dex_util::recompute_dex_header_sums(&mut dex);
        std::fs::create_dir_all(&out_dir).expect("create dex out dir");
        std::fs::write(std::path::Path::new(&out_dir).join(&name), &dex)
            .expect("write patched dex");
    }
}

/// Land the Game Assistant region-list ops (Settings.isRow pinned true in
/// the haptic, 4D-vibration and constant readers) on the real ZuiGameHelper
/// APK. Set `DYNOBOX_GAMEHELPER_APK`; optionally set
/// `DYNOBOX_GAMEHELPER_ROW_DEX_OUT` to dump the patched dex.
#[test]
#[ignore = "fixture: set DYNOBOX_GAMEHELPER_APK"]
fn bundled_debloat_gamehelper_row_lists_land_on_real_apk() {
    let path = crate::test_fixtures::env("DYNOBOX_GAMEHELPER_APK");
    let doc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let targets = [
        (
            "Lcom/zui/game/service/util/HapticUtils;",
            "openHapticEffect",
        ),
        (
            "Lcom/zui/game/service/vibrate/VibrationToolKt;",
            "isGameSupport4dVibration",
        ),
        ("Lcom/zui/game/service/util/ConstValueKt;", "<clinit>"),
    ];
    let ops: Vec<&DbpOp> = targets
        .iter()
        .map(|(class, method)| {
            doc.ops
                .iter()
                .find(|op| {
                    matches!(op, DbpOp::InvokeConstBool { scan_class, scan_method, value, .. }
                            if scan_class == class
                                && scan_method.as_deref() == Some(*method)
                                && *value)
                })
                .unwrap_or_else(|| panic!("debloat-common must carry the {class} ROW-list op"))
        })
        .collect();
    let apk = std::fs::read(&path).expect("read apk");
    let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
    let entries: Vec<_> = zip
        .entries
        .iter()
        .filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= apk.len()
        })
        .collect();
    let mut landed = vec![0usize; ops.len()];
    for entry in entries {
        let original = &apk[entry.data_start..entry.data_start + entry.compressed_size];
        let mut patched = original.to_vec();
        let mut modified = false;
        for (index, op) in ops.iter().enumerate() {
            if apply_one_op(&mut patched, op).unwrap() {
                assert_eq!(
                    patched.len(),
                    original.len(),
                    "patch must preserve dex length"
                );
                assert_eq!(
                    entry.name, "classes2.dex",
                    "row-list ops live in classes2.dex"
                );
                landed[index] += 1;
                modified = true;
            }
        }
        if modified && let Ok(out) = std::env::var("DYNOBOX_GAMEHELPER_ROW_DEX_OUT") {
            crate::dex_util::recompute_dex_header_sums(&mut patched);
            std::fs::create_dir_all(&out).expect("create dex out dir");
            std::fs::write(std::path::Path::new(&out).join(&entry.name), &patched)
                .expect("write patched dex");
        }
    }
    assert_eq!(
        landed,
        vec![1, 1, 1],
        "each row-list op must land exactly once"
    );
}

/// Shape of the NetworkAccelerate ops: VPN starts nop'ed, activation and
/// expiry pinned, server calls nop'ed, and the two VPN rows left disabled.
#[test]
fn bundled_debloat_network_accel_op_shape() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let ops: Vec<&DbpOp> = dc
        .ops
        .iter()
        .filter(|op| op.file() == "system/priv-app/NetworkAccelerate/NetworkAccelerate.apk")
        .collect();
    assert_eq!(
        ops.len(),
        11,
        "eleven NetworkAccelerate ops (8 base + 3 A17)"
    );
    for op in &ops {
        assert_eq!(op.partition(), "system");
    }
    let start_vpn = ops
        .iter()
        .filter(|op| {
            matches!(op, DbpOp::MethodNop { class, method, .. }
                    if class == "Lcom/android/networkaccelerate/NetworkAccelService;"
                        && (method == "doStartVpn" || method == "startVpnWhenEnterMeeting"))
        })
        .count();
    assert_eq!(start_vpn, 2, "both VPN start paths must be nop'ed");
    let pinned = ops
        .iter()
        .filter(|op| matches!(op, DbpOp::MethodConstBool { .. }))
        .count();
    assert_eq!(pinned, 2, "activation and expiry readers must be pinned");
    let calls = ops
        .iter()
        .filter(|op| {
            matches!(op, DbpOp::MethodNop { method, .. }
                    if method == "queryDeviceInfo" || method == "activateDevice")
        })
        .count();
    assert_eq!(calls, 2, "both server entry points must be nop'ed");
    let row_patch = ops
        .iter()
        .find(|op| matches!(op, DbpOp::MethodCodePatch { method, .. } if method == "updateState"))
        .expect("updateState row patch");
    match row_patch {
        DbpOp::MethodCodePatch { replacements, .. } => {
            assert_eq!(replacements.len(), 1);
            assert_eq!(replacements[0].expected, 2);
            assert_eq!(
                replacements[0].to, "6e 20 ${pref_set_enabled:u16} 20 00",
                "both VPN rows must take the zero register"
            );
        }
        _ => unreachable!(),
    }
    let summaries = ops
        .iter()
        .filter(|op| {
            matches!(op, DbpOp::MethodCodePatch { method, replacements, .. }
                    if method == "updateState"
                        && replacements.len() == 2
                        && replacements.iter().all(|r| r.to == "00 00 00 00 00 00"))
        })
        .count();
    assert_eq!(summaries, 1, "both row summaries must be dropped");
}

/// Launcher settings ops: the cloud row hides while the auto-reorder and Blue
/// Point rows survive their gates. Set `DYNOBOX_ZUILAUNCHER_APK`.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUILAUNCHER_APK"]
fn bundled_launcher_settings_ops_land_on_real_apk() {
    let path = crate::test_fixtures::env("DYNOBOX_ZUILAUNCHER_APK");
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let cloud = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::InvokeConstBool { scan_method, .. }
                    if scan_method.as_deref() == Some("N"))
        })
        .expect("cloud row op");
    let reorder = uc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::InvokeConstBool { scan_method, .. }
                    if scan_method.as_deref() == Some("L"))
        })
        .expect("auto reorder op");
    let blue = uc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::InvokeConstBool { scan_method, .. }
                    if scan_method.as_deref() == Some("M"))
        })
        .expect("blue point op");
    for (op, want) in [(cloud, false), (reorder, false), (blue, true)] {
        match op {
            DbpOp::InvokeConstBool { file, value, .. } => {
                assert_eq!(file, "system/priv-app/ZuiLauncher/ZuiLauncher.apk");
                assert_eq!(*value, want);
            }
            _ => unreachable!(),
        }
    }
    let apk = std::fs::read(&path).expect("read apk");
    let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
    let mut landed = vec![0usize; 3];
    for entry in zip.entries.iter().filter(|e| {
        e.name.ends_with(".dex")
            && e.compression_method == 0
            && !e.uses_data_descriptor
            && !e.is_zip64
            && e.data_start + e.compressed_size <= apk.len()
    }) {
        let original = &apk[entry.data_start..entry.data_start + entry.compressed_size];
        for (index, op) in [cloud, reorder, blue].iter().enumerate() {
            let mut dex = original.to_vec();
            if apply_one_op(&mut dex, op).unwrap() {
                assert_eq!(dex.len(), original.len(), "patch must preserve dex length");
                landed[index] += 1;
            }
        }
    }
    assert_eq!(
        landed,
        vec![1, 1, 1],
        "each launcher op must land exactly once"
    );
}

/// Land the NetworkAccelerate ops on the real app dex. Set
/// `DYNOBOX_NETWORKACCEL_DEX` (the extracted STORED classes.dex); optionally
/// set `DYNOBOX_NETWORKACCEL_DEX_OUT` to dump the patched dex.
#[test]
#[ignore = "fixture: set DYNOBOX_NETWORKACCEL_DEX"]
fn bundled_debloat_network_accel_lands_on_real_dex() {
    let path = crate::test_fixtures::env("DYNOBOX_NETWORKACCEL_DEX");
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let ops: Vec<&DbpOp> = dc
        .ops
        .iter()
        .filter(|op| op.file() == "system/priv-app/NetworkAccelerate/NetworkAccelerate.apk")
        .collect();
    assert_eq!(ops.len(), 8);
    let original = std::fs::read(&path).expect("read dex");
    let mut patched = original.clone();
    let mut landed = 0usize;
    for op in &ops {
        if apply_one_op(&mut patched, op).unwrap() {
            landed += 1;
        }
    }
    assert_eq!(
        patched.len(),
        original.len(),
        "patch must preserve dex length"
    );
    assert_eq!(landed, 8, "every NetworkAccelerate op must land");
    if let Ok(out) = std::env::var("DYNOBOX_NETWORKACCEL_DEX_OUT") {
        crate::dex_util::recompute_dex_header_sums(&mut patched);
        std::fs::write(&out, &patched).expect("write patched dex");
    }
}

/// Shape of the Game Assistant region-list ops: each pins Settings.isRow
/// true inside one reader method.
#[test]
fn bundled_debloat_gamehelper_row_lists_op_shape() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let targets = [
        (
            "Lcom/zui/game/service/util/HapticUtils;",
            "openHapticEffect",
        ),
        (
            "Lcom/zui/game/service/vibrate/VibrationToolKt;",
            "isGameSupport4dVibration",
        ),
        ("Lcom/zui/game/service/util/ConstValueKt;", "<clinit>"),
    ];
    for (class, method) in targets {
        let op = dc
            .ops
            .iter()
            .find(|op| {
                matches!(op, DbpOp::InvokeConstBool { scan_class, scan_method, .. }
                        if scan_class == class && scan_method.as_deref() == Some(method))
            })
            .unwrap_or_else(|| panic!("missing {class} row-list op"));
        match op {
            DbpOp::InvokeConstBool {
                partition,
                file,
                target_class,
                target_method,
                proto,
                site_index,
                value,
                ..
            } => {
                assert_eq!(partition, "system");
                assert_eq!(file, "system/priv-app/ZuiGameHelper/ZuiGameHelper.apk");
                assert_eq!(target_class, "Lcom/zui/game/service/di/Settings;");
                assert_eq!(target_method, "isRow");
                assert_eq!(proto, "()Z");
                assert_eq!(*site_index, None);
                assert!(*value, "{class} must read the ROW list");
            }
            _ => unreachable!(),
        }
    }
}

/// Shape of the Game Assistant feature-key op: the three WUJI keys are
/// repointed at `key_floating_info` through string symbols.
#[test]
fn bundled_debloat_gamehelper_feature_key_op_shape() {
    let dc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let op = dc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, .. }
                    if class.contains("FeaturesBaseOnRomKt"))
        })
        .expect("debloat-common must carry the Game Helper feature-key op");
    match op {
        DbpOp::MethodCodePatch {
            file,
            method,
            proto,
            symbols,
            replacements,
            ..
        } => {
            assert_eq!(file, "system/priv-app/ZuiGameHelper/ZuiGameHelper.apk");
            assert_eq!(method, "<clinit>");
            assert_eq!(proto, "()V");
            for name in ["key_we_chat", "key_qq", "key_floating_info"] {
                assert!(
                    symbols.iter().any(|symbol| symbol.name() == name),
                    "symbol {name} must be declared"
                );
            }
            assert_eq!(replacements.len(), 2, "the WeChat and QQ tiles");
            for r in replacements {
                assert_eq!(r.expected, 1);
                assert!(r.to.contains("${key_floating_info:u16}"));
            }
        }
        _ => unreachable!(),
    }
}

/// The AOD date-pattern op: the else branch reads its pattern from the
/// keyguard_widget_format_date_ex resource, and the same 98-byte window
/// rewrites the fa/cs/th/ms branch into an equivalent helper chain so the
/// enlargement still fits the fixed-size code item.
#[test]
fn bundled_fix_common_aod_date_op_shape() {
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let op = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, .. }
                    if class.contains("LenovoViewClock"))
        })
        .expect("fix-common must carry the AOD date op");
    match op {
        DbpOp::MethodCodePatch {
            partition,
            file,
            method,
            proto,
            symbols,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system_ext");
            assert_eq!(file, "priv-app/ZuiSystemUI/ZuiSystemUI.apk");
            assert_eq!(method, "updateTime");
            assert_eq!(proto, "()V");
            for name in ["get_string", "helper_m", "time_field"] {
                assert!(
                    symbols.iter().any(|symbol| symbol.name() == name),
                    "symbol {name} must be declared"
                );
            }
            assert_eq!(
                replacements.len(),
                5,
                "one window rewrite plus four retargets"
            );
            for r in replacements {
                assert_eq!(r.expected, 1);
            }
            assert!(replacements[0].from.contains("${mmm_d:u16}"));
            assert!(replacements[0].to.contains("${get_string:u16}"));
            assert!(
                !replacements[0].to.contains("${mmm_d:u16}"),
                "the literal pattern must give way to the resource read"
            );
        }
        _ => unreachable!(),
    }
}

/// Land the AOD date-pattern op on the real ZuiSystemUI APK. Set
/// `DYNOBOX_ZUISYSTEMUI_APK`; optionally set
/// `DYNOBOX_ZUISYSTEMUI_AOD_DEX_OUT` to write the patched dex file.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUISYSTEMUI_APK"]
fn bundled_fix_common_aod_date_lands_on_real_apk() {
    let path = crate::test_fixtures::env("DYNOBOX_ZUISYSTEMUI_APK");
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let op = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class.contains("LenovoViewClock") && method == "updateTime")
        })
        .expect("AOD date op");
    let apk = std::fs::read(&path).expect("read apk");
    let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
    let entries: Vec<_> = zip
        .entries
        .iter()
        .filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= apk.len()
        })
        .collect();

    let mut landed = Vec::new();
    for entry in entries {
        let original = &apk[entry.data_start..entry.data_start + entry.compressed_size];
        let mut dex = original.to_vec();
        if apply_one_op(&mut dex, op).unwrap() {
            assert_eq!(dex.len(), original.len(), "patch must preserve dex length");
            landed.push((entry.name.clone(), dex));
        }
    }
    assert_eq!(landed.len(), 1, "the AOD date op must land in one dex");
    let (name, mut dex) = landed.pop().expect("one dex carries the AOD date op");
    assert_eq!(name, "classes.dex", "the AOD op lands in the first dex");
    if let Ok(out) = std::env::var("DYNOBOX_ZUISYSTEMUI_AOD_DEX_OUT") {
        crate::dex_util::recompute_dex_header_sums(&mut dex);
        std::fs::write(&out, &dex).expect("write patched dex");
    }
}

/// Shape check for the QS header date op: the skeleton formatter call in
/// `VariableDateViewController.access$updateClock` gives way to a
/// literal-pattern `android.icu.text.SimpleDateFormat`, so a translated
/// pattern such as "M월 d일 EEEE" keeps its month/day literals.
#[test]
fn bundled_fix_common_qs_header_date_op_shape() {
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let op = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/android/systemui/statusbar/policy/VariableDateViewController;"
                        && method == "access$updateClock")
        })
        .expect("fix-common must carry the QS header date op");
    match op {
        DbpOp::MethodCodePatch {
            partition,
            file,
            proto,
            symbols,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system_ext");
            assert_eq!(file, "priv-app/ZuiSystemUI/ZuiSystemUI.apk");
            assert_eq!(
                proto,
                "(Lcom/android/systemui/statusbar/policy/VariableDateViewController;)V"
            );
            for name in ["get_instance_for_skeleton", "icu_sdf", "icu_sdf_init"] {
                assert!(
                    symbols.iter().any(|symbol| symbol.name() == name),
                    "symbol {name} must be declared"
                );
            }
            assert_eq!(replacements.len(), 1);
            let replacement = &replacements[0];
            assert_eq!(replacement.expected, 1);
            assert_eq!(
                replacement.from,
                "71 20 ${get_instance_for_skeleton:u16} 10 00 0c 00 38 00 11 00"
            );
            assert_eq!(
                replacement.to,
                "22 02 ${icu_sdf:u16} 70 30 ${icu_sdf_init:u16} 02 01 07 20"
            );
        }
        _ => unreachable!(),
    }
}

/// Land the QS header date op on the real ZuiSystemUI APK. Set
/// `DYNOBOX_ZUISYSTEMUI_APK`; optionally set
/// `DYNOBOX_ZUISYSTEMUI_QS_DATE_DEX_OUT` to write the patched dex file.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUISYSTEMUI_APK"]
fn bundled_fix_common_qs_header_date_lands_on_real_apk() {
    let path = crate::test_fixtures::env("DYNOBOX_ZUISYSTEMUI_APK");
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let op = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/android/systemui/statusbar/policy/VariableDateViewController;"
                        && method == "access$updateClock")
        })
        .expect("QS header date op");
    let apk = std::fs::read(&path).expect("read apk");
    let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
    let entries: Vec<_> = zip
        .entries
        .iter()
        .filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= apk.len()
        })
        .collect();

    let mut landed = Vec::new();
    for entry in entries {
        let original = &apk[entry.data_start..entry.data_start + entry.compressed_size];
        let mut dex = original.to_vec();
        if apply_one_op(&mut dex, op).unwrap() {
            assert_eq!(dex.len(), original.len(), "patch must preserve dex length");
            landed.push((entry.name.clone(), dex));
        }
    }
    assert_eq!(
        landed.len(),
        1,
        "the QS header date op must land in one dex"
    );
    let (name, mut dex) = landed.pop().expect("one dex carries the QS header date op");
    assert_eq!(
        name, "classes2.dex",
        "the QS header date op lands in classes2.dex"
    );
    if let Ok(out) = std::env::var("DYNOBOX_ZUISYSTEMUI_QS_DATE_DEX_OUT") {
        crate::dex_util::recompute_dex_header_sums(&mut dex);
        std::fs::write(&out, &dex).expect("write patched dex");
    }
}

/// Shape checks for the floating-view mode ladder unlock: both floating
/// views always offer mode 16 in their mode cycle. Newer builds dropped
/// `key_super_god_mode` from the WUJI keyList so the legacy
/// ItemSuperGodMode unlock machinery (onClick guard, first-time
/// visibility pin, Settings.getSupportSuperGogMode pin) was removed from
/// unlock-common — the ladder is the only remaining path to the mode.
#[test]
fn bundled_unlock_common_super_god_ladder_op_shape() {
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();

    assert!(
        !uc.ops.iter().any(|op| matches!(op,
            DbpOp::MethodCodePatch { class, .. }
                if class == "Lcom/zui/game/service/sys/item/ItemSuperGodMode;"
                    || class == "Lcom/zui/game/service/di/Settings;")),
        "the legacy ItemSuperGodMode/Settings pin ops must stay removed"
    );
    assert!(
        !uc.ops
            .iter()
            .any(|op| matches!(op, DbpOp::InvokeConstBool { scan_class, .. }
            if scan_class.starts_with(
                "Lcom/zui/game/service/ui/GameHelperViewController$getCurrentView$1$"))),
        "the first-time visibility pins must stay removed"
    );

    for (expected_class, expected_hits) in [
        ("Lcom/zui/game/service/ui/view/FloatingMainViewNew;", 1usize),
        (
            "Lcom/zui/game/service/ui/view/FloatingMainViewRight;",
            2usize,
        ),
    ] {
        let op = uc
            .ops
            .iter()
            .find(|op| {
                matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == expected_class && method == "getNextMode")
            })
            .unwrap_or_else(|| panic!("unlock-common must carry the {expected_class} op"));
        match op {
            DbpOp::MethodCodePatch {
                symbols,
                replacements,
                ..
            } => {
                for (method, proto) in [
                    ("isHidDeviceConnected", "()Z"),
                    ("valueOf", "(I)Ljava/lang/Integer;"),
                    ("add", "(Ljava/lang/Object;)Z"),
                    ("getSettings", "()Lcom/zui/game/service/di/Settings;"),
                    ("getSupportPerformanceMode", "()Z"),
                ] {
                    assert!(
                        symbols.iter().any(
                            |symbol| matches!(symbol, DbpCodeSymbol::Method { method: m, proto: p, .. }
                            if m == method && p == proto)
                        ),
                        "missing symbol {method}{proto}"
                    );
                }
                assert_eq!(replacements.len(), 2);
                assert_eq!(replacements[0].expected, expected_hits);
                assert!(
                    replacements[0].to.ends_with("00 00 00 00"),
                    "the fan skip branch must be nop'ed"
                );
                // Power save (add 4) must come before balanced (add 1) and
                // performance (add 2), so the cycle is
                // power save -> balanced -> performance -> turbo.
                assert_eq!(replacements[1].expected, 1);
                assert!(replacements[1].from.starts_with("12 11"));
                assert!(
                    replacements[1].to.starts_with("71 00 ${settings_get:u16}"),
                    "the support check must move to the front of the list"
                );
                assert!(
                    replacements[1].to.contains(
                        "12 42 71 10 ${integer_value_of:u16} 02 00 0c 02 72 20 ${list_add:u16} 20 00 12 11"
                    ),
                    "mode 4 must precede mode 1"
                );
            }
            _ => unreachable!(),
        }
    }
}

/// The ROW gate flip otherwise exposes a disabled taskbar search-bar row on a
/// PRC build without the Google search app.
#[test]
fn bundled_unlock_common_hides_taskbar_search_bar() {
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let op = uc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodConstInt { class, method, .. }
                if class == "Lcom/lenovo/settings/system/taskbar/TaskbarSearchBarController;"
                    && method == "getAvailabilityStatus")
        })
        .expect("taskbar search-bar availability op");
    match op {
        DbpOp::MethodConstInt { value, .. } => assert_eq!(*value, 3),
        other => panic!("unexpected taskbar op: {other:?}"),
    }
}

/// Land the floating-view mode ladder ops on the real ZuiGameHelper APK:
/// both `getNextMode` variants must nop their HID-connected skip branch so
/// mode 16 stays reachable without a cooling fan. Set
/// `DYNOBOX_GAMEHELPER_APK`; optionally set
/// `DYNOBOX_GAMEHELPER_GODMODE_DEX_OUT` to write the patched dex file with
/// every landing op applied.
#[test]
#[ignore = "fixture: set DYNOBOX_GAMEHELPER_APK"]
fn bundled_unlock_common_super_god_ladder_lands_on_real_apk() {
    let path = crate::test_fixtures::env("DYNOBOX_GAMEHELPER_APK");
    let uc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let floating: Vec<&DbpOp> = uc
        .ops
        .iter()
        .filter(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                if (class == "Lcom/zui/game/service/ui/view/FloatingMainViewNew;"
                    || class == "Lcom/zui/game/service/ui/view/FloatingMainViewRight;")
                    && method == "getNextMode")
        })
        .collect();
    assert_eq!(floating.len(), 2, "portrait and landscape mode cycles");
    let apk = std::fs::read(&path).expect("read apk");
    let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
    let entries: Vec<_> = zip
        .entries
        .iter()
        .filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= apk.len()
        })
        .collect();

    let classes4 = entries
        .iter()
        .find(|e| e.name == "classes4.dex")
        .expect("classes4.dex entry");
    let original = &apk[classes4.data_start..classes4.data_start + classes4.compressed_size];
    let mut combined = original.to_vec();

    for op in &floating {
        let mut landed = Vec::new();
        for entry in &entries {
            let bytes = &apk[entry.data_start..entry.data_start + entry.compressed_size];
            let mut fresh = bytes.to_vec();
            if apply_one_op(&mut fresh, op).unwrap() {
                assert_eq!(fresh.len(), bytes.len(), "patch must preserve dex length");
                landed.push(entry.name.clone());
            }
        }
        assert_eq!(landed.len(), 1, "each op must land in one dex");
        assert_eq!(landed[0], "classes4.dex", "ops land in classes4.dex");
        assert!(apply_one_op(&mut combined, op).unwrap(), "combined dex");
    }

    assert_eq!(
        combined.len(),
        original.len(),
        "patches must preserve dex length"
    );
    if let Ok(out) = std::env::var("DYNOBOX_GAMEHELPER_GODMODE_DEX_OUT") {
        crate::dex_util::recompute_dex_header_sums(&mut combined);
        std::fs::write(&out, &combined).expect("write patched dex");
    }
}

/// Shape check for the fix-common sidebar op: one whole-instruction swap
/// of the `const/16 v2, 0x7f6` type load in `FloatService.initSideBarView`
/// to `const/16 v2, 0x7d3` (TYPE_SYSTEM_ALERT).
#[test]
fn bundled_fix_common_sidebar_window_type_op_shape() {
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let op = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/zui/freeform/sidebar/FloatService;"
                        && method == "initSideBarView")
        })
        .expect("fix-common must carry the sidebar window type op");
    match op {
        DbpOp::MethodCodePatch {
            partition,
            file,
            method,
            proto,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiFreeformBar/ZuiFreeformBar.apk");
            assert_eq!(method, "initSideBarView");
            assert_eq!(proto, "()V");
            assert_eq!(replacements.len(), 1);
            assert_eq!(replacements[0].from, "13 02 f6 07");
            assert_eq!(replacements[0].to, "13 02 d3 07");
            assert_eq!(replacements[0].expected, 1);
        }
        _ => unreachable!(),
    }

    let trusted = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                    if class == "Lcom/zui/freeform/sidebar/FloatService;"
                        && method == "setNoMoveAnim")
        })
        .expect("fix-common must carry the sidebar trusted-flag op");
    match trusted {
        DbpOp::MethodCodePatch {
            file,
            proto,
            symbols,
            replacements,
            ..
        } => {
            assert_eq!(file, "system/priv-app/ZuiFreeformBar/ZuiFreeformBar.apk");
            assert_eq!(proto, "(Landroid/view/WindowManager$LayoutParams;)V");
            let sym = symbols
                .iter()
                .find(|s| s.name() == "get_int")
                .expect("get_int symbol");
            match sym {
                DbpCodeSymbol::Method {
                    class,
                    method,
                    proto,
                    ..
                } => {
                    assert_eq!(class, "Ljava/lang/reflect/Field;");
                    assert_eq!(method, "getInt");
                    assert_eq!(proto, "(Ljava/lang/Object;)I");
                }
                _ => panic!("get_int must be a method symbol"),
            }
            assert_eq!(replacements.len(), 1);
            assert_eq!(
                replacements[0].to, "14 00 48 00 00 20 00 00",
                "0x20000048 = trusted overlay | no-move animation | system overlay"
            );
            assert_eq!(replacements[0].expected, 1);
        }
        _ => unreachable!(),
    }
}

/// Land the sidebar window ops on the real ZuiFreeformBar APK: the
/// TYPE_SYSTEM_ALERT retype in `initSideBarView` and the trusted-flag
/// constant in `setNoMoveAnim`. Set `DYNOBOX_FREEFORMBAR_APK`; optionally
/// set `DYNOBOX_FREEFORMBAR_DEX_OUT` to write the patched dex file.
#[test]
#[ignore = "fixture: set DYNOBOX_FREEFORMBAR_APK"]
fn bundled_fix_common_sidebar_window_type_lands_on_real_apk() {
    let path = crate::test_fixtures::env("DYNOBOX_FREEFORMBAR_APK");
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();
    let apk = std::fs::read(&path).expect("read apk");
    let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
    for method in ["initSideBarView", "setNoMoveAnim"] {
        let op = fc
            .ops
            .iter()
            .find(|op| {
                matches!(op, DbpOp::MethodCodePatch { class, method: m, .. }
                        if class == "Lcom/zui/freeform/sidebar/FloatService;"
                            && m == method)
            })
            .unwrap_or_else(|| panic!("sidebar op for {method}"));
        let mut landed = Vec::new();
        for entry in zip.entries.iter().filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= apk.len()
        }) {
            let original = &apk[entry.data_start..entry.data_start + entry.compressed_size];
            let mut dex = original.to_vec();
            if apply_one_op(&mut dex, op).unwrap() {
                assert_eq!(dex.len(), original.len(), "patch must preserve dex length");
                landed.push((entry.name.clone(), dex));
            }
        }
        assert_eq!(landed.len(), 1, "the {method} op must land in one dex");
        let (name, mut dex) = landed.pop().expect("one dex carries the op");
        assert!(
            name == "classes.dex" || name == "classes2.dex",
            "the {method} op lands in one of the two app dex files"
        );
        if let Ok(out) = std::env::var("DYNOBOX_FREEFORMBAR_DEX_OUT") {
            crate::dex_util::recompute_dex_header_sums(&mut dex);
            let file = std::path::Path::new(&out).join(format!("{method}.dex"));
            std::fs::write(&file, &dex).expect("write patched dex");
        }
    }
}

/// Land the debloat-wuji market-name ops on a real vendor build.prop. Set
/// `DYNOBOX_VENDOR_BUILD_PROP`; optionally set
/// `DYNOBOX_VENDOR_BUILD_PROP_OUT` to write the patched bytes.
#[test]
#[ignore = "fixture: set DYNOBOX_VENDOR_BUILD_PROP"]
fn change_name_lands_on_real_vendor_build_prop() {
    let path = crate::test_fixtures::env("DYNOBOX_VENDOR_BUILD_PROP");
    let doc = load_dbp(&patches_dir().join("debloat-wuji.dbp")).unwrap();
    let ops: Vec<&DbpOp> = doc
        .ops
        .iter()
        .filter(|op| matches!(op, DbpOp::TextReplace { .. }))
        .collect();
    assert_eq!(ops.len(), 3, "debloat-wuji must patch every market name");
    let bytes = std::fs::read(&path).expect("read build.prop");
    let text = String::from_utf8_lossy(&bytes);
    let mut patched = bytes.clone();
    for op in &ops {
        let DbpOp::TextReplace { from, to, all, .. } = op else {
            unreachable!("filtered text ops only")
        };
        assert_eq!(
            text.matches(from.as_str()).count(),
            1,
            "`{from}` must appear exactly once in the stock file"
        );
        assert_eq!(
            patch_text_replacement(&mut patched, from.as_bytes(), to.as_bytes(), *all),
            1,
            "`{from}` must be replaced exactly once"
        );
    }
    assert_eq!(
        patched.len(),
        bytes.len(),
        "text_replace must preserve the file length"
    );
    let patched_text = String::from_utf8_lossy(&patched);
    assert_eq!(
        patched_text.matches("Legion Tab Y700 5G").count(),
        3,
        "all three market names must read Legion Tab Y700 5G"
    );
    if let Ok(out) = std::env::var("DYNOBOX_VENDOR_BUILD_PROP_OUT") {
        std::fs::write(out, &patched).expect("write patched build.prop");
    }
}

/// Land the three new debloat-common security ops (app-recommendation
/// hide + disable, install-scan disable) on the real apks. Set
/// `DYNOBOX_ZUISETTINGS_APK` and/or `DYNOBOX_ZUIPACKAGEINSTALLER_APK`.
#[test]
fn debloat_security_new_ops_land_on_real_apks() {
    fn land(apk_path: &str, op: &DbpOp) -> usize {
        let apk = std::fs::read(apk_path).expect("read apk");
        let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
        let mut hits = 0usize;
        for e in zip.entries.iter().filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= apk.len()
        }) {
            let mut dex = apk[e.data_start..e.data_start + e.compressed_size].to_vec();
            if apply_one_op(&mut dex, op).unwrap() {
                hits += 1;
            }
        }
        hits
    }
    let doc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();

    if let Ok(p) = std::env::var("DYNOBOX_ZUISETTINGS_APK") {
        let hide = doc
                .ops
                .iter()
                .find(|o| matches!(o, DbpOp::InvokeConstBool { scan_class, .. } if scan_class.contains("ZuiEmergencyDashboardFragment")))
                .expect("app-recommendation hide op");
        assert_eq!(
            land(&p, hide),
            1,
            "app-recommendation hide should land once"
        );
        let guard = doc
                .ops
                .iter()
                .find(|o| matches!(o, DbpOp::MethodConstInt { class, .. } if class.contains("AppInstallationGuardPreferenceController")))
                .expect("app-installation-guard hide op");
        assert_eq!(
            land(&p, guard),
            1,
            "app-installation-guard hide should land"
        );
    }

    if let Ok(p) = std::env::var("DYNOBOX_ZUISECURITY_APK") {
        // Old and current ID generations coexist; each build lands
        // exactly one of them in one dex.
        let navs: Vec<_> = doc
                .ops
                .iter()
                .filter(|o| matches!(o, DbpOp::ForceViewGone { scan_class, .. } if scan_class.contains("MainNavigationActivity")))
                .collect();
        assert_eq!(navs.len(), 2, "old + current nav ops");
        let total: usize = navs.iter().map(|nav| land(&p, nav)).sum();
        assert_eq!(total, 1, "exactly one nav variant should land in one dex");
        // Emit the ZuiSecurity dex with the landing nav op applied for
        // dexdump check (permission + antivirus rows ->
        // 2 setVisibility(GONE)).
        if let Ok(out) = std::env::var("DYNOBOX_ZUISECURITY_NAV_DEX_OUT") {
            let apk = std::fs::read(&p).expect("read apk");
            let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
            for e in zip
                .entries
                .iter()
                .filter(|e| e.name.ends_with(".dex") && e.compression_method == 0)
            {
                for nav in &navs {
                    let mut dex = apk[e.data_start..e.data_start + e.compressed_size].to_vec();
                    if apply_one_op(&mut dex, nav).unwrap() {
                        crate::dex_util::recompute_dex_header_sums(&mut dex);
                        std::fs::write(std::path::Path::new(&out).join(&e.name), &dex).unwrap();
                    }
                }
            }
        }
    }

    if let Ok(p) = std::env::var("DYNOBOX_ZUIPACKAGEINSTALLER_APK") {
        let rec = doc
            .ops
            .iter()
            .find(|o| matches!(o, DbpOp::MethodNop { method, .. } if method == "getRecommendApp"))
            .expect("getRecommendApp nop op");
        assert_eq!(land(&p, rec), 1, "getRecommendApp nop should land once");
        let scan = doc
            .ops
            .iter()
            .find(|o| matches!(o, DbpOp::InvokeConstInt { .. }))
            .expect("install-scan op");
        assert_eq!(land(&p, scan), 1, "install-scan getInt force should land");

        // Optionally emit the classes.dex with BOTH installer ops applied
        // (sums recomputed) for structural validation via dexdump.
        if let Ok(out) = std::env::var("DYNOBOX_ZUIPACKAGEINSTALLER_DEX_OUT") {
            let apk = std::fs::read(&p).expect("read apk");
            let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
            let e = zip
                .entries
                .iter()
                .find(|e| e.name == "classes.dex" && e.compression_method == 0)
                .expect("classes.dex");
            let mut dex = apk[e.data_start..e.data_start + e.compressed_size].to_vec();
            assert!(apply_one_op(&mut dex, rec).unwrap());
            assert!(apply_one_op(&mut dex, scan).unwrap());
            crate::dex_util::recompute_dex_header_sums(&mut dex);
            std::fs::write(std::path::Path::new(&out).join("classes.dex"), &dex).unwrap();
        }
    }
}

/// Land the unlock-common autorun-default ops on the real ZuiSecurity
/// APK and services.jar: the seed patch, the update-preserve nop, and the
/// relative-start default. Set `DYNOBOX_ZUISECURITY_APK` and/or
/// `DYNOBOX_SERVICES_JAR`.
#[test]
fn debloat_security_autorun_defaults_land_on_real_apks() {
    fn land(apk_path: &str, op: &DbpOp) -> usize {
        let apk = std::fs::read(apk_path).expect("read apk");
        let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
        let mut hits = 0usize;
        for e in zip.entries.iter().filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= apk.len()
        }) {
            let mut dex = apk[e.data_start..e.data_start + e.compressed_size].to_vec();
            if apply_one_op(&mut dex, op).unwrap() {
                hits += 1;
            }
        }
        hits
    }
    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    if let Ok(p) = std::env::var("DYNOBOX_ZUISECURITY_APK") {
        let seed = doc
                .ops
                .iter()
                .find(|o| matches!(o, DbpOp::MethodCodePatch { class, .. } if class.contains("AutoRunDataUtils")))
                .expect("autorun seed op");
        assert_eq!(land(&p, seed), 1, "autorun seed patch should land once");
        let keep = doc
                .ops
                .iter()
                .find(|o| matches!(o, DbpOp::NopInvoke { scan_class, .. } if scan_class.contains("AutoRunPkgReceiver")))
                .expect("autorun update-preserve op");
        assert_eq!(
            land(&p, keep),
            1,
            "autorun update-preserve nop should land once"
        );
    }
    if let Ok(p) = std::env::var("DYNOBOX_SERVICES_JAR") {
        let rel = doc
                .ops
                .iter()
                .find(|o| matches!(o, DbpOp::MethodCodePatch { class, .. } if class.contains("ZuiSecurityServiceBinder")))
                .expect("relative-start default op");
        assert_eq!(
            land(&p, rel),
            1,
            "relative-start default patch should land once"
        );
    }
}

/// Apply the unlock-common Circle to Search dex ops to the real apks. Set
/// `DYNOBOX_ZUISYSTEMUI_DEX_DIR` (AssistManager op) and/or
/// `DYNOBOX_ZUISETTINGS_DEX_DIR` (isCircleToSearchEnable op); optionally the
/// matching `*_OUT` dirs to dump patched dexes for disassembly.
#[test]
fn bundled_enable_circle_to_search_lands_on_real_dex() {
    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let sysui_op = doc
            .ops
            .iter()
            .find(|o| matches!(o, DbpOp::InvokeConstBool { scan_class, .. } if scan_class.contains("AssistManager")))
            .expect("AssistManager op");
    let settings_op = doc
            .ops
            .iter()
            .find(|o| matches!(o, DbpOp::InvokeConstBool { scan_method: Some(m), .. } if m == "isCircleToSearchEnable"))
            .expect("isCircleToSearchEnable op");

    let apply_dir = |env_dir: &str, env_out: &str, op: &DbpOp| {
        let Ok(dir) = std::env::var(env_dir) else {
            return None;
        };
        let dir = std::path::Path::new(&dir);
        let mut landed = 0usize;
        for n in 1..=9 {
            let name = if n == 1 {
                "classes.dex".to_string()
            } else {
                format!("classes{n}.dex")
            };
            let Ok(mut dex) = std::fs::read(dir.join(&name)) else {
                continue;
            };
            if apply_one_op(&mut dex, op).unwrap() {
                landed += 1;
                crate::dex_util::recompute_dex_header_sums(&mut dex);
                if let Ok(out) = std::env::var(env_out) {
                    std::fs::write(std::path::Path::new(&out).join(&name), &dex).unwrap();
                }
            }
        }
        Some(landed)
    };

    if let Some(landed) = apply_dir(
        "DYNOBOX_ZUISYSTEMUI_DEX_DIR",
        "DYNOBOX_ZUISYSTEMUI_DEX_OUT",
        sysui_op,
    ) {
        assert_eq!(
            landed, 1,
            "AssistManager isDeviceRow op should land in one dex"
        );
    }
    if let Some(landed) = apply_dir(
        "DYNOBOX_ZUISETTINGS_DEX_DIR",
        "DYNOBOX_ZUISETTINGS_DEX_OUT",
        settings_op,
    ) {
        assert_eq!(
            landed, 1,
            "isCircleToSearchEnable op should land in one dex"
        );
    }
}

/// Land the ROW-branch keyboard-name ops on the real services.jar: the
/// three static initializers that compare ro.config.lgsi.region against
/// "row". Set `DYNOBOX_SERVICES_JAR`; optionally
/// `DYNOBOX_ROW_SERVICES_DEX_OUT` to dump each patched dex for
/// disassembly.
#[test]
fn bundled_row_keyboard_names_land_on_real_services_jar() {
    fn land(jar_path: &str, op: &DbpOp, dump: &str) -> usize {
        let jar = std::fs::read(jar_path).expect("read services.jar");
        let zip = crate::zip_util::parse_zip_central_directory(&jar).expect("zip");
        let mut hits = 0usize;
        for e in zip.entries.iter().filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= jar.len()
        }) {
            let mut dex = jar[e.data_start..e.data_start + e.compressed_size].to_vec();
            if apply_one_op(&mut dex, op).unwrap() {
                hits += 1;
                crate::dex_util::recompute_dex_header_sums(&mut dex);
                if let Ok(dir) = std::env::var("DYNOBOX_ROW_SERVICES_DEX_OUT") {
                    let _ = std::fs::write(std::path::Path::new(&dir).join(dump), &dex);
                }
            }
        }
        hits
    }

    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    for (class, dump) in [
        ("KeyboardConfigParser", "row_keyboard_config_parser.dex"),
        ("KeyboardConstants", "row_keyboard_constants.dex"),
        (
            "InputManagerServiceDelegate",
            "row_input_manager_service_delegate.dex",
        ),
    ] {
        let op = doc
            .ops
            .iter()
            .find(|o| {
                matches!(o, DbpOp::InvokeConstBool { scan_class, .. }
                        if scan_class.contains(class))
            })
            .unwrap_or_else(|| panic!("{class} row op"));
        match op {
            DbpOp::InvokeConstBool {
                file,
                scan_method,
                target_class,
                target_method,
                proto,
                value,
                ..
            } => {
                assert_eq!(file, "system/framework/services.jar");
                assert_eq!(scan_method.as_deref(), Some("<clinit>"));
                assert_eq!(target_class, "Ljava/lang/Object;");
                assert_eq!(target_method, "equals");
                assert_eq!(proto, "(Ljava/lang/Object;)Z");
                assert!(*value, "{class} must read as a row product");
            }
            _ => unreachable!(),
        }
        if let Ok(p) = std::env::var("DYNOBOX_SERVICES_JAR") {
            assert_eq!(land(&p, op, dump), 1, "{class} row op should land once");
        }
    }
}

/// Land the ROW freeze-policy op on the real services.jar: the OomAdjuster
/// initializer that seeds isPrcSku (getZuiFreezePolicy's gate). Set
/// `DYNOBOX_SERVICES_JAR`; optionally `DYNOBOX_ROW_SERVICES_DEX_OUT`.
#[test]
fn bundled_row_freeze_policy_lands_on_real_services_jar() {
    fn land(jar_path: &str, op: &DbpOp, dump: &str) -> usize {
        let jar = std::fs::read(jar_path).expect("read services.jar");
        let zip = crate::zip_util::parse_zip_central_directory(&jar).expect("zip");
        let mut hits = 0usize;
        for e in zip.entries.iter().filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= jar.len()
        }) {
            let mut dex = jar[e.data_start..e.data_start + e.compressed_size].to_vec();
            if apply_one_op(&mut dex, op).unwrap() {
                hits += 1;
                crate::dex_util::recompute_dex_header_sums(&mut dex);
                if let Ok(dir) = std::env::var("DYNOBOX_ROW_SERVICES_DEX_OUT") {
                    let _ = std::fs::write(std::path::Path::new(&dir).join(dump), &dex);
                }
            }
        }
        hits
    }

    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let op = doc
        .ops
        .iter()
        .find(|o| {
            matches!(o, DbpOp::InvokeConstBool { scan_class, .. }
                    if scan_class.contains("OomAdjuster"))
        })
        .expect("OomAdjuster row op");
    match op {
        DbpOp::InvokeConstBool {
            file,
            scan_method,
            target_class,
            target_method,
            proto,
            value,
            ..
        } => {
            assert_eq!(file, "system/framework/services.jar");
            assert_eq!(scan_method.as_deref(), Some("<clinit>"));
            assert_eq!(target_class, "Ljava/lang/Object;");
            assert_eq!(target_method, "equals");
            assert_eq!(proto, "(Ljava/lang/Object;)Z");
            assert!(!*value, "the PRC sku flag must stay off");
        }
        _ => unreachable!(),
    }
    if let Ok(p) = std::env::var("DYNOBOX_SERVICES_JAR") {
        assert_eq!(
            land(&p, op, "row_oom_adjuster.dex"),
            1,
            "OomAdjuster row op should land once"
        );
    }
}

/// Land the ROW notification-color op on the real services.jar: the
/// isROW read in NotificationManagerService.onBootPhase. Set
/// `DYNOBOX_SERVICES_JAR`; optionally `DYNOBOX_ROW_SERVICES_DEX_OUT`.
#[test]
fn bundled_row_notification_colors_land_on_real_services_jar() {
    fn land(jar_path: &str, op: &DbpOp, dump: &str) -> usize {
        let jar = std::fs::read(jar_path).expect("read services.jar");
        let zip = crate::zip_util::parse_zip_central_directory(&jar).expect("zip");
        let mut hits = 0usize;
        for e in zip.entries.iter().filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= jar.len()
        }) {
            let mut dex = jar[e.data_start..e.data_start + e.compressed_size].to_vec();
            if apply_one_op(&mut dex, op).unwrap() {
                hits += 1;
                crate::dex_util::recompute_dex_header_sums(&mut dex);
                if let Ok(dir) = std::env::var("DYNOBOX_ROW_SERVICES_DEX_OUT") {
                    let _ = std::fs::write(std::path::Path::new(&dir).join(dump), &dex);
                }
            }
        }
        hits
    }

    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let op = doc
        .ops
        .iter()
        .find(|o| {
            matches!(o, DbpOp::FieldConstBool { scan_class, .. }
                    if scan_class.contains("NotificationManagerService"))
        })
        .expect("notification color row op");
    match op {
        DbpOp::FieldConstBool {
            file,
            scan_method,
            target_class,
            target_field,
            value,
            ..
        } => {
            assert_eq!(file, "system/framework/services.jar");
            assert_eq!(scan_method.as_deref(), Some("onBootPhase"));
            assert_eq!(
                target_class,
                "Lcom/android/server/notification/NotificationManagerService;"
            );
            assert_eq!(target_field, "isROW");
            assert!(*value, "the ROW effect set must be selected");
        }
        _ => unreachable!(),
    }
    if let Ok(p) = std::env::var("DYNOBOX_SERVICES_JAR") {
        assert_eq!(
            land(&p, op, "row_notification_manager_service.dex"),
            1,
            "notification color row op should land once"
        );
    }
}

/// Land the ROW One Vision compat-list op on the real services.jar: the
/// two OvcFeatureFlags reads in OvCommonCompatConfigs.readXml. Set
/// `DYNOBOX_SERVICES_JAR`; optionally `DYNOBOX_ROW_SERVICES_DEX_OUT`.
#[test]
fn bundled_row_one_vision_packages_land_on_real_services_jar() {
    fn land(jar_path: &str, op: &DbpOp, dump: &str) -> usize {
        let jar = std::fs::read(jar_path).expect("read services.jar");
        let zip = crate::zip_util::parse_zip_central_directory(&jar).expect("zip");
        let mut hits = 0usize;
        for e in zip.entries.iter().filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= jar.len()
        }) {
            let mut dex = jar[e.data_start..e.data_start + e.compressed_size].to_vec();
            if apply_one_op(&mut dex, op).unwrap() {
                hits += 1;
                crate::dex_util::recompute_dex_header_sums(&mut dex);
                if let Ok(dir) = std::env::var("DYNOBOX_ROW_SERVICES_DEX_OUT") {
                    let _ = std::fs::write(std::path::Path::new(&dir).join(dump), &dex);
                }
            }
        }
        hits
    }

    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let op = doc
        .ops
        .iter()
        .find(|o| {
            matches!(o, DbpOp::MethodCodePatch { class, .. }
                    if class.contains("OvCommonCompatConfigs"))
        })
        .expect("one vision row op");
    match op {
        DbpOp::MethodCodePatch {
            file,
            method,
            proto,
            symbols,
            replacements,
            ..
        } => {
            assert_eq!(file, "system/framework/services.jar");
            assert_eq!(method, "readXml");
            assert_eq!(proto, "()V");
            for (name, field) in [("is_prc", "isPrc"), ("is_row", "isRow")] {
                let sym = symbols
                    .iter()
                    .find(|s| s.name() == name)
                    .unwrap_or_else(|| panic!("{name} symbol"));
                match sym {
                    DbpCodeSymbol::Field {
                        class,
                        field: f,
                        ty,
                        ..
                    } => {
                        assert_eq!(class, "Landroid/util/OvcFeatureFlags;");
                        assert_eq!(f, field);
                        assert_eq!(ty, "Z");
                    }
                    _ => panic!("{name} symbol must be a field"),
                }
            }
            assert_eq!(replacements.len(), 2, "both flag reads are flipped");
            for r in replacements {
                assert_eq!(r.expected, 1);
            }
        }
        _ => unreachable!(),
    }
    if let Ok(p) = std::env::var("DYNOBOX_SERVICES_JAR") {
        assert_eq!(
            land(&p, op, "row_ov_common_compat_configs.dex"),
            1,
            "one vision row op should land once"
        );
    }
}

/// Apply the unlock-common Google-services ops to real firmware fixtures.
/// Set `DYNOBOX_ZUISETTINGS_DEX_DIR` and/or `DYNOBOX_SERVICES_DEX_DIR`.
#[test]
fn bundled_enable_google_services_lands_on_real_dex() {
    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let settings_op = doc
        .ops
        .iter()
        .find(|o| {
            matches!(
                o,
                DbpOp::MethodConstInt {
                    class,
                    method,
                    ..
                } if class.contains("GoogleServicesPreferenceController")
                    && method == "getAvailabilityStatus"
            )
        })
        .expect("GoogleServicesPreferenceController op");
    let services_op = doc
        .ops
        .iter()
        .find(|o| {
            matches!(
                o,
                DbpOp::InvokeConstBool {
                    scan_method: Some(m),
                    target_method,
                    ..
                } if m == "disableGmsApps" && target_method == "isPrcVersion"
            )
        })
        .expect("disableGmsApps isPrcVersion op");

    let apply_dir = |env_dir: &str, op: &DbpOp| {
        let Ok(dir) = std::env::var(env_dir) else {
            return None;
        };
        let dir = std::path::Path::new(&dir);
        let mut landed = 0usize;
        for n in 1..=9 {
            let name = if n == 1 {
                "classes.dex".to_string()
            } else {
                format!("classes{n}.dex")
            };
            let Ok(mut dex) = std::fs::read(dir.join(&name)) else {
                continue;
            };
            if apply_one_op(&mut dex, op).unwrap() {
                landed += 1;
            }
        }
        Some(landed)
    };

    if let Some(landed) = apply_dir("DYNOBOX_ZUISETTINGS_DEX_DIR", settings_op) {
        assert_eq!(
            landed, 1,
            "GoogleServicesPreferenceController op should land exactly once"
        );
    }
    if let Some(landed) = apply_dir("DYNOBOX_SERVICES_DEX_DIR", services_op) {
        assert_eq!(
            landed, 1,
            "disableGmsApps isPrcVersion op should land exactly once"
        );
    }
}

/// Apply the debloat-common launcher ops to the real ZuiLauncher dexes.
/// Set `DYNOBOX_ZUILAUNCHER_DEX_DIR`.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUILAUNCHER_DEX_DIR"]
fn bundled_debloat_launcher_lands_on_real_dex() {
    let dir = crate::test_fixtures::env("DYNOBOX_ZUILAUNCHER_DEX_DIR");
    let doc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();
    let ops: Vec<&DbpOp> = doc
        .ops
        .iter()
        .filter(|op| op.file() == "system/priv-app/ZuiLauncher/ZuiLauncher.apk")
        .collect();
    assert_eq!(ops.len(), 8, "all eight debloat-common launcher ops");
    let dir = std::path::Path::new(&dir);
    let mut landed = 0usize;
    let mut regular_badge_sites = 0usize;
    let mut zui_badge_sites = 0usize;
    let mut row_clone_overlay_sites = 0usize;
    for name in ["classes.dex", "classes2.dex", "classes3.dex"] {
        let Ok(mut dex) = std::fs::read(dir.join(name)) else {
            continue;
        };
        for op in &ops {
            if apply_one_op(&mut dex, op).unwrap() {
                landed += 1;
            }
        }
        regular_badge_sites += force_invoke_const_bool(
            &mut dex,
            "Lcom/android/launcher3/icons/BaseIconFactory;",
            Some("createBadgedIconBitmap"),
            "Lcom/android/launcher3/icons/GraphicsUtils;",
            "isZuiRow",
            "Z",
            &[],
            false,
        )
        .unwrap();
        zui_badge_sites += force_invoke_const_bool(
            &mut dex,
            "Lcom/android/launcher3/icons/BaseIconFactory;",
            Some("createBadgedIconBitmapZui"),
            "Lcom/android/launcher3/icons/GraphicsUtils;",
            "isZuiRow",
            "Z",
            &[],
            false,
        )
        .unwrap();
        row_clone_overlay_sites += force_invoke_const_bool(
            &mut dex,
            "Lcom/android/launcher3/icons/BitmapInfo;",
            Some("a"),
            "Lcom/android/launcher3/icons/GraphicsUtils;",
            "isZuiRow",
            "Z",
            &[],
            false,
        )
        .unwrap();
    }
    assert_eq!(landed, 6, "all six merged launcher ops should land");
    assert_eq!(regular_badge_sites, 0, "regular PRC badge gate is patched");
    assert_eq!(
        zui_badge_sites, 1,
        "the unrelated first Zui icon-style gate remains ROW"
    );
    assert_eq!(
        row_clone_overlay_sites, 0,
        "ROW clone-chain overlay gate is patched"
    );
}

/// Apply the debloat-common FontActivity op to a real HomeSettings APK.
/// Set `DYNOBOX_ZUIHOMESETTINGS_APK`.
#[test]
fn bundled_debloat_theme_lands_on_real_apk() {
    fn land(apk_path: &str, op: &DbpOp) -> usize {
        let apk = std::fs::read(apk_path).expect("read apk");
        let zip = crate::zip_util::parse_zip_central_directory(&apk).expect("zip");
        let mut hits = 0usize;
        for e in zip.entries.iter().filter(|e| {
            e.name.ends_with(".dex")
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
                && e.data_start + e.compressed_size <= apk.len()
        }) {
            let mut dex = apk[e.data_start..e.data_start + e.compressed_size].to_vec();
            if apply_one_op(&mut dex, op).unwrap() {
                hits += 1;
            }
        }
        hits
    }
    let doc = load_dbp(&patches_dir().join("debloat-common.dbp")).unwrap();

    if let Ok(p) = std::env::var("DYNOBOX_ZUIHOMESETTINGS_APK") {
        let font = doc
            .ops
            .iter()
            .find(|o| {
                matches!(
                    o,
                    DbpOp::InvokeConstBool { scan_class, target_method, .. }
                        if scan_class.contains("FontActivity")
                            && target_method == "isBusinessProject"
                )
            })
            .expect("FontActivity isBusinessProject op");
        assert_eq!(
            land(&p, font),
            1,
            "FontActivity isBusinessProject force should land in one dex"
        );
    }
}

/// Apply the bundled ZuiSettings locale ops to the real ZuiSettings dexes.
/// Set `DYNOBOX_ZUISETTINGS_DEX_DIR`.
#[test]
#[ignore = "fixture: set DYNOBOX_ZUISETTINGS_DEX_DIR"]
fn bundled_unlock_locales_lands_on_real_dex() {
    let dir = crate::test_fixtures::env("DYNOBOX_ZUISETTINGS_DEX_DIR");
    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let ops: Vec<&DbpOp> = doc
        .ops
        .iter()
        .filter(|op| {
            matches!(
                op,
                DbpOp::InvokeConstBool { file, scan_class, scan_method, .. }
                    if file == "system/priv-app/ZuiSettings/ZuiSettings.apk"
                        && (scan_class
                            .starts_with("Lcom/android/settings/localepicker/")
                            || scan_class
                                .starts_with("Lcom/android/settings/regionalpreferences/")
                            || scan_method.as_deref() == Some("getChangedName"))
            )
        })
        .collect();
    assert_eq!(ops.len(), 13, "the ZuiSettings locale ops");
    let dir = std::path::Path::new(&dir);
    let mut op_hits = vec![0usize; ops.len()];
    for name in [
        "classes.dex",
        "classes2.dex",
        "classes3.dex",
        "classes4.dex",
        "classes5.dex",
        "classes6.dex",
    ] {
        let Ok(mut dex) = std::fs::read(dir.join(name)) else {
            continue;
        };
        for (op_index, op) in ops.iter().enumerate() {
            if apply_one_op(&mut dex, op).unwrap() {
                op_hits[op_index] += 1;
            }
        }
    }
    assert!(
        op_hits.iter().all(|&hits| hits == 1),
        "every merged locale op must land in exactly one dex; per-op hits: {op_hits:?}"
    );
}

/// Apply the bundled PenService locale op to the real PenService dexes.
/// Set `DYNOBOX_PENSERVICE_DEX_DIR`.
#[test]
#[ignore = "fixture: set DYNOBOX_PENSERVICE_DEX_DIR"]
fn bundled_unlock_locales_penservice_lands_on_real_dex() {
    let dir = crate::test_fixtures::env("DYNOBOX_PENSERVICE_DEX_DIR");
    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).unwrap();
    let ops: Vec<&DbpOp> = doc
        .ops
        .iter()
        .filter(|op| op.file() == "system/priv-app/PenService/PenService.apk")
        .collect();
    assert_eq!(ops.len(), 1);
    let dir = std::path::Path::new(&dir);
    let mut op_hits = vec![0usize; ops.len()];
    for name in [
        "classes.dex",
        "classes2.dex",
        "classes3.dex",
        "classes4.dex",
        "classes5.dex",
    ] {
        let Ok(mut dex) = std::fs::read(dir.join(name)) else {
            continue;
        };
        for (op_index, op) in ops.iter().enumerate() {
            if apply_one_op(&mut dex, op).unwrap() {
                op_hits[op_index] += 1;
            }
        }
    }
    assert_eq!(op_hits, vec![1], "PenService locale op must land once");
}

#[test]
fn partition_name_safety() {
    assert!(partition_name_is_safe("system"));
    assert!(partition_name_is_safe("vbmeta_system"));
    assert!(!partition_name_is_safe(""));
    assert!(!partition_name_is_safe("../input/system"));
    assert!(!partition_name_is_safe("a/b"));
    assert!(!partition_name_is_safe(".."));
    assert!(!partition_name_is_safe("C:system"));
}

#[test]
fn file_path_safety() {
    assert!(file_path_is_safe("system/priv-app/X/X.apk"));
    assert!(!file_path_is_safe(""));
    assert!(!file_path_is_safe("/etc/passwd"));
    assert!(!file_path_is_safe("\\abs"));
    assert!(!file_path_is_safe("system/../../escape"));
    assert!(!file_path_is_safe("C:/x"));
}

fn write_temp_dbp(body: &str) -> tempfile::NamedTempFile {
    use std::io::Write;
    let mut f = tempfile::NamedTempFile::new().unwrap();
    f.write_all(body.as_bytes()).unwrap();
    f.flush().unwrap();
    f
}

#[test]
fn load_rejects_non_boolean_proto() {
    let f = write_temp_dbp(
        r#"
name = "t"
[[op]]
kind = "method_const_bool"
partition = "system"
file = "system/x.apk"
class = "L;"
method = "m"
proto = "()V"
value = true
"#,
    );
    let err = load_dbp(f.path()).unwrap_err().to_string();
    assert!(err.contains("boolean"), "got: {err}");
}

#[test]
fn load_rejects_non_integer_proto_for_method_const_int() {
    let f = write_temp_dbp(
        r#"
name = "t"
[[op]]
kind = "method_const_int"
partition = "system"
file = "system/framework/services.jar"
class = "Lcom/android/server/policy/PhoneWindowManager;"
method = "getResolvedLongPressOnPowerBehavior"
proto = "()Z"
value = 1
"#,
    );
    let err = load_dbp(f.path()).unwrap_err().to_string();
    assert!(err.contains("integer"), "got: {err}");
}

#[test]
fn load_validates_preference_controller_hide_fields() {
    for (class, key, field, expected) in [
        ("bad", "user_experience", "mUserExperience", "class"),
        (
            "Lcom/lenovo/settings/privacy/UserExperienceSwitchController;",
            "",
            "mUserExperience",
            "preference_key",
        ),
        (
            "Lcom/lenovo/settings/privacy/UserExperienceSwitchController;",
            "user_experience",
            "",
            "preference_field",
        ),
    ] {
        let body = format!(
            r#"
name = "t"
[[op]]
kind = "preference_controller_hide"
partition = "system"
file = "system/priv-app/ZuiSettings/ZuiSettings.apk"
class = "{class}"
preference_key = "{key}"
preference_field = "{field}"
"#
        );
        let f = write_temp_dbp(&body);
        let err = load_dbp(f.path()).unwrap_err().to_string();
        assert!(err.contains(expected), "got: {err}");
    }
}

#[test]
fn load_rejects_unsafe_resource_name_for_resource_bool() {
    let f = write_temp_dbp(
        r#"
name = "t"
[[op]]
kind = "resource_bool"
partition = "product"
file = "app/Config.apk"
resource = "../escape"
value = false
"#,
    );
    let err = load_dbp(f.path()).unwrap_err().to_string();
    assert!(err.contains("unsafe resource"), "got: {err}");
}

#[test]
fn load_rejects_unequal_text_replace_lengths() {
    let f = write_temp_dbp(
        r#"
name = "t"
[[op]]
kind = "text_replace"
partition = "system"
file = "system/build.prop"
from = "short"
to = "longer"
"#,
    );
    let err = load_dbp(f.path()).unwrap_err().to_string();
    assert!(err.contains("identical byte length"), "got: {err}");
}

#[test]
fn load_rejects_invalid_method_code_patch_replacements() {
    for (replacement, expected_message) in [
        (
            r#"from = "00"
to = "00 00""#,
            "size-preserving",
        ),
        (
            r#"from = "xyz"
to = "00""#,
            "invalid byte",
        ),
        (
            r#"from = "00 00"
to = "00 00"
expected = 0"#,
            "must be non-zero",
        ),
    ] {
        let body = format!(
            r#"
name = "t"
[[op]]
kind = "method_code_patch"
partition = "system_ext"
file = "priv-app/X/X.apk"
class = "Lcom/x/Y;"
method = "m"
proto = "()V"
[[op.replacement]]
{replacement}
"#
        );
        let f = write_temp_dbp(&body);
        let err = load_dbp(f.path()).unwrap_err().to_string();
        assert!(err.contains(expected_message), "got: {err}");
    }
}

#[test]
fn load_accepts_symbolic_method_code_patch_references() {
    let f = write_temp_dbp(
        r#"
name = "t"
[[op]]
kind = "method_code_patch"
partition = "system_ext"
file = "priv-app/X/X.apk"
class = "Lcom/x/Y;"
method = "m"
proto = "()V"

[[op.symbol]]
name = "is_empty"
kind = "method"
class = "Ljava/util/ArrayList;"
method = "isEmpty"
proto = "()Z"

[[op.replacement]]
from = "6e 10 ${is_empty:u16} 00 00 0a 00"
to = "6e 10 ${is_empty:u16} 00 00 0a 01"
"#,
    );
    let doc = load_dbp(f.path()).expect("symbolic method-code patch");
    let op = doc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { symbols, .. }
                    if symbols.iter().any(|symbol| symbol.name() == "is_empty"))
        })
        .expect("symbolic method_code_patch op");
    match op {
        DbpOp::MethodCodePatch {
            symbols,
            replacements,
            ..
        } => {
            assert_eq!(symbols.len(), 1);
            assert_eq!(replacements.len(), 1);
        }
        _ => panic!("expected method_code_patch"),
    }
}

#[test]
fn load_rejects_invalid_method_code_patch_symbols() {
    for (symbols, from, to, expected_message) in [
        (
            r#"
[[op.symbol]]
name = "same"
kind = "string"
value = "first"
[[op.symbol]]
name = "same"
kind = "string"
value = "second"
"#,
            "1a 00 ${same:u16}",
            "0e 00 00 00",
            "duplicate symbol",
        ),
        (
            "",
            "1a 00 ${missing:u16}",
            "0e 00 00 00",
            "undefined symbol",
        ),
        (
            r#"
[[op.symbol]]
name = "unused"
kind = "string"
value = "unused"
"#,
            "00 00",
            "12 00",
            "unused symbol",
        ),
        (
            r#"
[[op.symbol]]
name = "text"
kind = "string"
value = "text"
"#,
            "1a 00 ${text:u32}",
            "0e 00 00 00 00 00",
            "does not accept u32",
        ),
    ] {
        let body = format!(
            r#"
name = "t"
[[op]]
kind = "method_code_patch"
partition = "system_ext"
file = "priv-app/X/X.apk"
class = "Lcom/x/Y;"
method = "m"
proto = "()V"
{symbols}
[[op.replacement]]
from = "{from}"
to = "{to}"
"#
        );
        let f = write_temp_dbp(&body);
        let err = load_dbp(f.path()).unwrap_err().to_string();
        assert!(err.contains(expected_message), "got: {err}");
    }
}

#[test]
fn load_rejects_unsafe_partition() {
    let f = write_temp_dbp(
        r#"
name = "t"
[[op]]
kind = "method_const_bool"
partition = "../input/system"
file = "system/x.apk"
class = "L;"
method = "m"
value = true
"#,
    );
    let err = load_dbp(f.path()).unwrap_err().to_string();
    assert!(err.contains("unsafe partition"), "got: {err}");
}

#[test]
fn unknown_field_rejected() {
    let err = toml::from_str::<DbpDocument>(
        r#"
name = "t"
[[op]]
kind = "method_const_bool"
partition = "system"
file = "a"
class = "L;"
method = "m"
value = true
bogus = 1
"#,
    );
    assert!(err.is_err());
}

fn put_u32(buf: &mut [u8], off: usize, value: u32) {
    buf[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

fn push_chunk_header(buf: &mut Vec<u8>, ty: u16, header_size: u16) -> usize {
    let off = buf.len();
    buf.extend_from_slice(&ty.to_le_bytes());
    buf.extend_from_slice(&header_size.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    off
}

fn finish_chunk(buf: &mut [u8], off: usize) {
    put_u32(buf, off + 4, (buf.len() - off) as u32);
}

fn encode_len8(out: &mut Vec<u8>, len: usize) {
    assert!(len < 0x80);
    out.push(len as u8);
}

fn string_pool(strings: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    let header = push_chunk_header(&mut out, 0x0001, 28);
    out.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // styleCount
    out.extend_from_slice(&0x100u32.to_le_bytes()); // UTF-8
    out.extend_from_slice(&((28 + strings.len() * 4) as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // stylesStart
    let mut data = Vec::new();
    for s in strings {
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        encode_len8(&mut data, s.chars().count());
        encode_len8(&mut data, s.len());
        data.extend_from_slice(s.as_bytes());
        data.push(0);
    }
    out.extend_from_slice(&data);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    finish_chunk(&mut out, header);
    out
}

fn synthetic_bool_arsc(entries: &[(&str, bool)]) -> Vec<u8> {
    let mapped: Vec<(&str, u8, u32)> = entries
        .iter()
        .map(|(name, value)| (*name, 0x12u8, if *value { u32::MAX } else { 0 }))
        .collect();
    synthetic_value_arsc(&mapped)
}

/// Build a minimal single-package `resources.arsc` whose entries carry an
/// arbitrary `Res_value` `(data_type, data)` each, keyed by name.
fn synthetic_value_arsc(entries: &[(&str, u8, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    let table = push_chunk_header(&mut out, 0x0002, 12);
    out.extend_from_slice(&1u32.to_le_bytes()); // package count
    out.extend_from_slice(&string_pool(&[]));

    let package = out.len();
    out.extend_from_slice(&0x0200u16.to_le_bytes());
    out.extend_from_slice(&288u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0x7fu32.to_le_bytes());
    let mut package_name = vec![0u8; 256];
    for (i, u) in "synthetic.overlay".encode_utf16().enumerate() {
        package_name[i * 2..i * 2 + 2].copy_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&package_name);
    out.extend_from_slice(&288u32.to_le_bytes()); // typeStrings
    out.extend_from_slice(&0u32.to_le_bytes()); // lastPublicType
    let key_strings_off = 288 + string_pool(&["bool"]).len();
    out.extend_from_slice(&(key_strings_off as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // lastPublicKey
    out.extend_from_slice(&0u32.to_le_bytes()); // typeIdOffset

    out.extend_from_slice(&string_pool(&["bool"]));
    let key_names: Vec<&str> = entries.iter().map(|(name, _, _)| *name).collect();
    out.extend_from_slice(&string_pool(&key_names));

    let type_spec = push_chunk_header(&mut out, 0x0202, 16);
    out.push(1); // type id: bool
    out.push(0);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for _ in entries {
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    finish_chunk(&mut out, type_spec);

    let ty = push_chunk_header(&mut out, 0x0201, 0x34);
    out.push(1); // type id: bool
    out.push(0);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    let entries_start = 0x34 + entries.len() * 4;
    out.extend_from_slice(&(entries_start as u32).to_le_bytes());
    out.extend_from_slice(&0x20u32.to_le_bytes()); // ResTable_config size
    out.resize(ty + 0x34, 0);
    for (i, _) in entries.iter().enumerate() {
        out.extend_from_slice(&((i * 16) as u32).to_le_bytes());
    }
    for (i, (_, data_type, data)) in entries.iter().enumerate() {
        out.extend_from_slice(&8u16.to_le_bytes()); // ResTable_entry size
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(i as u32).to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes()); // Res_value size
        out.push(0);
        out.push(*data_type);
        out.extend_from_slice(&data.to_le_bytes());
    }
    finish_chunk(&mut out, ty);
    finish_chunk(&mut out, package);
    finish_chunk(&mut out, table);
    out
}

fn arsc_bool_value(arsc: &[u8], resource: &str) -> Result<Option<bool>> {
    read_resources_arsc_bool(arsc, resource)
}

/// Read the raw `(data_type, data)` of a resource entry without mutating it.
fn arsc_raw_value(arsc: &[u8], resource: &str) -> Result<Option<(u8, u32)>> {
    let mut data = arsc.to_vec();
    find_or_patch_resources_arsc_value(&mut data, resource, None)
}

struct AuditFs {
    dir: std::path::PathBuf,
    bytes: std::collections::HashMap<(String, String), Option<Vec<u8>>>,
}

impl AuditFs {
    fn load(&mut self, partition: &str, file: &str) -> Result<Option<&mut Vec<u8>>> {
        let key = (partition.to_string(), file.to_string());
        if !self.bytes.contains_key(&key) {
            let img = self.dir.join(format!("{partition}.img"));
            let bytes = if img.is_file() {
                let mut volume = open_ext4_volume(&img)?;
                let comps: Vec<&str> = file.split('/').filter(|c| !c.is_empty()).collect();
                match lookup_inode_at_path(&mut volume, &comps)? {
                    Some(inode) if inode.is_file() => Some(
                        inode
                            .open_read(&mut volume)
                            .map_err(|e| anyhow!("read {file}: {e}"))?,
                    ),
                    _ => None,
                }
            } else {
                None
            };
            self.bytes.insert(key.clone(), bytes);
        }
        Ok(self.bytes.get_mut(&key).expect("cache entry").as_mut())
    }
}

/// Apply a single op to in-memory file bytes, mirroring the dispatch in
/// `apply_ops_to_file` minus the ext4 write-back. Ops see the mutations of
/// earlier ops on the same file, exactly as the engine applies them in
/// document order.
fn audit_apply_op(buf: &mut [u8], op: &DbpOp) -> Result<bool> {
    if let DbpOp::TextReplace { from, to, all, .. } = op {
        return Ok(patch_text_replacement(buf, from.as_bytes(), to.as_bytes(), *all) > 0);
    }
    if let DbpOp::BinaryReplace {
        from, to, expected, ..
    } = op
    {
        return apply_binary_replace(buf, from, to, *expected);
    }
    let zip = parse_zip_central_directory(buf)?;
    let dex_ranges: Vec<(usize, usize)> = zip
        .entries
        .iter()
        .filter(|e| e.is_classes_dex())
        .filter(|e| !(e.compression_method != 0 || e.uses_data_descriptor || e.is_zip64))
        .map(|e| (e.data_start, e.compressed_size))
        .filter(|&(start, size)| start + size <= buf.len())
        .collect();
    let arsc_range = zip
        .entries
        .iter()
        .find(|e| {
            e.name == "resources.arsc"
                && e.compression_method == 0
                && !e.uses_data_descriptor
                && !e.is_zip64
        })
        .map(|e| (e.data_start, e.compressed_size))
        .filter(|&(start, size)| start + size <= buf.len());
    let mut landed = false;
    for (start, size) in dex_ranges {
        if apply_one_op(&mut buf[start..start + size], op)? {
            landed = true;
        }
    }
    if let Some((start, size)) = arsc_range {
        let arsc = &mut buf[start..start + size];
        let hit = match op {
            DbpOp::ResourceBool {
                resource, value, ..
            } => patch_resources_arsc_bool(arsc, resource, *value)?,
            DbpOp::ResourceDimen { resource, dp, .. } => {
                patch_resources_arsc_dimen(arsc, resource, *dp)?
            }
            _ => false,
        };
        landed |= hit;
    }
    let hit = match op {
        DbpOp::ZipEntryReplace {
            entries, payload, ..
        } => {
            let template = parse_code_template(payload).map_err(anyhow::Error::msg)?;
            force_zip_entry_replace(buf, entries, &template.bytes)?
        }
        DbpOp::LayoutCollapse {
            node_id, expected, ..
        } => force_axml_collapse(buf, *node_id as u32, *expected)?,
        DbpOp::LayoutBackground {
            node_id,
            drawable,
            expected,
            ..
        } => force_axml_background(buf, *node_id as u32, *drawable as u32, *expected)?,
        DbpOp::LayoutIntAttribute {
            node_id,
            attribute,
            value,
            expected,
            ..
        } => force_axml_int_attribute(buf, *node_id as u32, attribute, *value as u32, *expected)?,
        DbpOp::PermissionProtection {
            permission,
            protection_level,
            ..
        } => force_axml_permission_protection(buf, permission, *protection_level)?,
        _ => false,
    };
    Ok(landed || hit)
}

fn audit_op_kind(op: &DbpOp) -> &'static str {
    match op {
        DbpOp::MethodConstBool { .. } => "method_const_bool",
        DbpOp::MethodConstInt { .. } => "method_const_int",
        DbpOp::MethodConstString { .. } => "method_const_string",
        DbpOp::MethodNop { .. } => "method_nop",
        DbpOp::MethodCodePatch { .. } => "method_code_patch",
        DbpOp::MethodCodeRedirect { .. } => "method_code_redirect",
        DbpOp::PreferenceControllerHide { .. } => "preference_controller_hide",
        DbpOp::ResourceBool { .. } => "resource_bool",
        DbpOp::ResourceDimen { .. } => "resource_dimen",
        DbpOp::TextReplace { .. } => "text_replace",
        DbpOp::BinaryReplace { .. } => "binary_replace",
        DbpOp::OtaCert { .. } => "ota_cert",
        DbpOp::ZipEntryReplace { .. } => "zip_entry_replace",
        DbpOp::LayoutCollapse { .. } => "layout_collapse",
        DbpOp::LayoutBackground { .. } => "layout_background",
        DbpOp::LayoutIntAttribute { .. } => "layout_int_attribute",
        DbpOp::PermissionProtection { .. } => "permission_protection",
        DbpOp::InvokeConstBool { .. } => "invoke_const_bool",
        DbpOp::InvokeConstInt { .. } => "invoke_const_int",
        DbpOp::FieldConstBool { .. } => "field_const_bool",
        DbpOp::IntentActionBroadcast { .. } => "intent_action_broadcast",
        DbpOp::MethodBroadcastFinish { .. } => "method_broadcast_finish",
        DbpOp::FragmentHide { .. } => "fragment_hide",
        DbpOp::NopInvoke { .. } => "nop_invoke",
        DbpOp::ForceViewGone { .. } => "force_view_gone",
        DbpOp::RemoteviewsHide { .. } => "remoteviews_hide",
    }
}

fn audit_op_label(op: &DbpOp) -> String {
    match op {
        DbpOp::MethodConstBool {
            class,
            method,
            value,
            ..
        } => format!("{class}.{method} -> {value}"),
        DbpOp::MethodConstInt {
            class,
            method,
            value,
            ..
        } => format!("{class}.{method} -> {value}"),
        DbpOp::MethodConstString {
            class,
            method,
            value,
            ..
        } => format!("{class}.{method} -> \"{value}\""),
        DbpOp::MethodNop {
            class,
            method,
            proto,
            ..
        } => format!("nop {class}.{method}{proto}"),
        DbpOp::MethodCodePatch {
            class,
            method,
            proto,
            replacements,
            ..
        } => format!(
            "code_patch {class}.{method}{proto} ({} repl)",
            replacements.len()
        ),
        DbpOp::MethodCodeRedirect {
            class,
            method,
            donor_class,
            donor_method,
            ..
        } => format!("redirect {class}.{method} -> {donor_class}.{donor_method}"),
        DbpOp::PreferenceControllerHide {
            class,
            preference_key,
            ..
        } => format!("pref_hide {class} key={preference_key}"),
        DbpOp::ResourceBool {
            resource, value, ..
        } => format!("arsc bool {resource} -> {value}"),
        DbpOp::ResourceDimen { resource, dp, .. } => {
            format!("arsc dimen {resource} -> {dp}dp")
        }
        DbpOp::OtaCert { cert, .. } => format!("trust only {cert}"),
        DbpOp::BinaryReplace {
            from, to, expected, ..
        } => format!(
            "binary {} bytes x{expected} -> {} bytes",
            from.split_whitespace().count(),
            to.split_whitespace().count()
        ),
        DbpOp::TextReplace { from, to, all, .. } => {
            let truncate = |s: &str| {
                let s = s.replace('\n', "\\n");
                if s.chars().count() > 44 {
                    format!("{}...", s.chars().take(43).collect::<String>())
                } else {
                    s
                }
            };
            format!(
                "text \"{}\" -> \"{}\"{}",
                truncate(from),
                truncate(to),
                if *all { " (all)" } else { "" }
            )
        }
        DbpOp::ZipEntryReplace { entries, .. } => format!(
            "zip {} entries [{}...]",
            entries.len(),
            entries.first().map(|e| e.as_str()).unwrap_or("")
        ),
        DbpOp::LayoutCollapse {
            node_id, expected, ..
        } => format!("collapse id={node_id:#x} x{expected}"),
        DbpOp::LayoutBackground {
            node_id,
            drawable,
            expected,
            ..
        } => format!("background id={node_id:#x} -> {drawable:#x} x{expected}"),
        DbpOp::LayoutIntAttribute {
            node_id,
            attribute,
            value,
            expected,
            ..
        } => format!("int-attr id={node_id:#x} {attribute}={value} x{expected}"),
        DbpOp::PermissionProtection {
            permission,
            protection_level,
            ..
        } => format!("permission {permission} -> {protection_level:#x}"),
        DbpOp::InvokeConstBool {
            scan_class,
            scan_method,
            target_class,
            target_method,
            value,
            ..
        } => format!(
            "{}{} :: {target_class}.{target_method} -> {value}",
            scan_class,
            scan_method
                .as_deref()
                .map(|m| format!(".{m}"))
                .unwrap_or_default()
        ),
        DbpOp::InvokeConstInt {
            scan_class,
            scan_method,
            target_class,
            target_method,
            value,
            ..
        } => format!(
            "{}{} :: {target_class}.{target_method} -> {value}",
            scan_class,
            scan_method
                .as_deref()
                .map(|m| format!(".{m}"))
                .unwrap_or_default()
        ),
        DbpOp::FieldConstBool {
            scan_class,
            scan_method,
            target_class,
            target_field,
            value,
            ..
        } => format!(
            "{}{} :: field {target_class}.{target_field} -> {value}",
            scan_class,
            scan_method
                .as_deref()
                .map(|m| format!(".{m}"))
                .unwrap_or_default()
        ),
        DbpOp::IntentActionBroadcast { from_action, .. } => {
            format!("action {from_action} -> broadcast")
        }
        DbpOp::MethodBroadcastFinish {
            class,
            method,
            action,
            ..
        } => format!("{class}.{method} broadcast {action} + finish"),
        DbpOp::FragmentHide {
            class,
            method,
            layout,
            ..
        } => format!("fragment {class}.{method} layout={layout:#x}"),
        DbpOp::NopInvoke {
            scan_class,
            scan_method,
            target_class,
            target_method,
            ..
        } => format!("nop invoke {scan_class}.{scan_method} :: {target_class}.{target_method}"),
        DbpOp::ForceViewGone {
            scan_class,
            scan_method,
            view_ids,
            ..
        } => format!("view_gone {scan_class}.{scan_method} ids={view_ids:?}"),
        DbpOp::RemoteviewsHide {
            scan_class,
            scan_method,
            view_id,
            ..
        } => format!("rv_hide {scan_class}.{scan_method} id={view_id:#x}"),
    }
}

/// Per-op landing audit for every bundled `.dbp` against a directory of
/// unpacked partition images (`<partition>.img`). Set
/// `DYNOBOX_DBP_AUDIT_DIR` to the unpack output; prints one line per op —
/// `APPLIED`, `SKIPPED` (target found, no site), `NOFILE` (path absent from
/// the image), `NOPART` (image missing), or `ERROR` — then a summary of the
/// non-landed ops. Read-only: nothing is written back to the images.
#[test]
#[ignore = "fixture: set DYNOBOX_DBP_AUDIT_DIR"]
fn audit_bundled_dbps_per_op() {
    let dir = std::path::PathBuf::from(crate::test_fixtures::env("DYNOBOX_DBP_AUDIT_DIR"));
    let mut fs = AuditFs {
        dir,
        bytes: std::collections::HashMap::new(),
    };
    let mut misses: Vec<String> = Vec::new();
    let mut landed_total = 0usize;
    let mut op_total = 0usize;

    for source in [
        "debloat-common.dbp",
        "debloat-wuji.dbp",
        "enable-adb-debug.dbp",
        "fix-common.dbp",
        "fix-wuji.dbp",
        "show-google-lens.dbp",
        "unlock-common.dbp",
    ] {
        let doc = load_dbp(&patches_dir().join(source)).expect("load bundled dbp");
        for (i, op) in doc.ops.iter().enumerate() {
            op_total += 1;
            let partition = op.partition();
            let file = op.file();
            let label = format!(
                "{source}#{i:02} {} {partition}:{file} :: {}",
                audit_op_kind(op),
                audit_op_label(op)
            );
            let status = if !fs.dir.join(format!("{partition}.img")).is_file() {
                "NOPART "
            } else {
                match fs.load(partition, file) {
                    Ok(None) => "NOFILE ",
                    Ok(Some(buf)) => match audit_apply_op(buf, op) {
                        Ok(true) => {
                            landed_total += 1;
                            "APPLIED"
                        }
                        Ok(false) => "SKIPPED",
                        Err(e) => {
                            misses.push(format!("ERROR   {label} ({e})"));
                            println!("ERROR   {label} ({e})");
                            continue;
                        }
                    },
                    Err(e) => {
                        misses.push(format!("ERROR   {label} ({e})"));
                        println!("ERROR   {label} ({e})");
                        continue;
                    }
                }
            };
            if status != "APPLIED" {
                misses.push(format!("{status} {label}"));
            }
            println!("{status} {label}");
        }
    }

    println!();
    println!(
        "=== audit: {landed_total}/{op_total} ops landed; {} not landed ===",
        misses.len()
    );
    for m in &misses {
        println!("  {m}");
    }
}

/// Dump every file referenced by the bundled `.dbp` ops out of the unpacked
/// partition images into `DYNOBOX_DBP_DUMP_OUT` as `<partition>__<name>`,
/// so the real target bytes are available for disassembly. Set
/// `DYNOBOX_DBP_AUDIT_DIR` to the unpacked output too.
#[test]
#[ignore = "fixture: set DYNOBOX_DBP_AUDIT_DIR + DYNOBOX_DBP_DUMP_OUT"]
fn dump_bundled_dbp_targets() {
    let dir = std::path::PathBuf::from(crate::test_fixtures::env("DYNOBOX_DBP_AUDIT_DIR"));
    let out = std::path::PathBuf::from(crate::test_fixtures::env("DYNOBOX_DBP_DUMP_OUT"));
    std::fs::create_dir_all(&out).expect("create dump dir");
    let mut fs = AuditFs {
        dir,
        bytes: std::collections::HashMap::new(),
    };
    for source in [
        "debloat-common.dbp",
        "debloat-wuji.dbp",
        "enable-adb-debug.dbp",
        "fix-common.dbp",
        "fix-wuji.dbp",
        "show-google-lens.dbp",
        "unlock-common.dbp",
    ] {
        let doc = load_dbp(&patches_dir().join(source)).expect("load bundled dbp");
        for op in &doc.ops {
            let name = format!("{}__{}", op.partition(), op.file().replace('/', "__"));
            match fs.load(op.partition(), op.file()) {
                Ok(Some(buf)) => {
                    std::fs::write(out.join(&name), &*buf).expect("write dump");
                    println!("dumped {name} ({} bytes)", buf.len());
                }
                Ok(None) => println!("MISSING {}:{}", op.partition(), op.file()),
                Err(e) => println!("ERROR {}:{} ({e})", op.partition(), op.file()),
            }
        }
    }
}

/// Real `framework-res.apk` fixture: patch `zui.permission.READ_THEMES` to
/// protection level 0 and verify the AXML manifest still parses with the new
/// value. Set `DYNOBOX_FRAMEWORK_RES_APK` to the APK extracted from the
/// target `system.img`.
#[test]
#[ignore = "fixture: set DYNOBOX_FRAMEWORK_RES_APK"]
fn permission_protection_lands_on_real_framework_res() {
    use std::io::{Cursor, Read};

    let path = crate::test_fixtures::env("DYNOBOX_FRAMEWORK_RES_APK");
    let original = std::fs::read(&path).expect("read framework-res.apk");
    let original_len = original.len();
    let mut patched = original;
    for permission in ["zui.permission.READ_THEMES", "zui.permission.WRITE_THEMES"] {
        crate::dex_patch::force_axml_permission_protection(&mut patched, permission, 0)
            .expect("patch permission");
    }
    assert_eq!(
        patched.len(),
        original_len,
        "archive length must not change"
    );
    if let Ok(out) = std::env::var("DYNOBOX_AXML_OUT") {
        std::fs::write(&out, &patched).expect("write patched APK");
    }

    let mut archive = zip::ZipArchive::new(Cursor::new(patched)).expect("zip");
    let mut manifest = Vec::new();
    archive
        .by_name("AndroidManifest.xml")
        .expect("manifest entry")
        .read_to_end(&mut manifest)
        .expect("read manifest");
    let elements = crate::axml::parse_axml_elements(&manifest).expect("parse patched AXML");
    for permission_name in ["zui.permission.READ_THEMES", "zui.permission.WRITE_THEMES"] {
        let permission = elements
            .iter()
            .find(|el| {
                el.name.as_deref() == Some("permission")
                    && el.attrs.iter().any(|attr| {
                        attr.name.as_deref() == Some("name")
                            && attr.string_value.as_deref() == Some(permission_name)
                    })
            })
            .expect("permission element");
        let level = permission
            .attrs
            .iter()
            .find(|attr| attr.name.as_deref() == Some("protectionLevel"))
            .expect("protectionLevel attribute");
        assert_eq!(
            level.data, 0,
            "{permission_name} protection level must be normal"
        );
    }
}

#[test]
fn bundled_unlock_common_zui_font_permission_op_shape() {
    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).expect("load unlock-common.dbp");
    let mut permissions = Vec::new();
    for op in &doc.ops {
        if let DbpOp::PermissionProtection {
            partition,
            file,
            permission,
            protection_level,
        } = op
        {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/framework/framework-res.apk");
            assert_eq!(*protection_level, 0);
            permissions.push(permission.as_str());
        }
    }
    permissions.sort_unstable();
    assert_eq!(
        permissions,
        [
            "zui.permission.ACCESS_THEME_MANAGER",
            "zui.permission.READ_THEMES",
            "zui.permission.WRITE_THEMES",
        ]
    );
}

/// SafeCenter's clean path falls back to killUid for non-special packages; the patch routes the shared false return to the background-kill branch.
#[test]
fn bundled_fix_common_safecenter_background_kill() {
    let fc = load_dbp(&patches_dir().join("fix-common.dbp")).unwrap();

    let safe = fc
        .ops
        .iter()
        .find(|op| {
            matches!(op, DbpOp::MethodCodePatch { class, method, .. }
                if class == "Lcom/lenovo/performance/root/LedroidRootWrapper;"
                    && method == "tryCallKillBackground")
        })
        .expect("SafeCenter killUid fallback");
    match safe {
        DbpOp::MethodCodePatch {
            partition,
            file,
            proto,
            replacements,
            ..
        } => {
            assert_eq!(partition, "system");
            assert_eq!(file, "system/priv-app/ZuiSecurity/ZuiSecurity.apk");
            assert_eq!(
                proto,
                "(Landroid/content/Context;Landroid/app/ActivityManager;Ljava/lang/String;Z)Z"
            );
            assert_eq!(replacements.len(), 1);
            assert_eq!(replacements[0].from, "12 03 0f 03");
            assert_eq!(replacements[0].to, "28 02 00 00");
        }
        other => panic!("unexpected SafeCenter op: {other:?}"),
    }
}

/// Newer-build PRC/ROW gate flips from `a17_prc_row_gate_report.md`: the tier-1
/// settings/tile gates plus the adopted tier-2 items (taskbar search bar,
/// Lab focus mode, standby power optimization). Every op is a per-call-site
/// pin; no region property is rewritten.
#[test]
fn bundled_unlock_a17_prc_row_gate_ops_shape() {
    let doc = load_dbp(&patches_dir().join("unlock-common.dbp")).expect("unlock-common.dbp");

    let has_bool_method = |class: &str, method: &str| {
        doc.ops.iter().any(|op| {
            matches!(op, DbpOp::MethodConstBool { class: c, method: m, value: true, .. }
                if c.as_str() == class && m.as_str() == method)
        })
    };
    let has_int_status = |class: &str| {
        doc.ops.iter().any(|op| {
            matches!(op, DbpOp::MethodConstInt { class: c, method: m, value: 0, .. }
                if c.as_str() == class && m == "getAvailabilityStatus")
        })
    };
    let has_invoke_row = |scan_class: &str, scan_method: &str, target_class: &str| {
        doc.ops.iter().any(|op| {
            matches!(op, DbpOp::InvokeConstBool {
                scan_class: sc,
                scan_method: Some(sm),
                target_class: tc,
                value: true,
                ..
            } if sc.as_str() == scan_class && sm.as_str() == scan_method && tc.as_str() == target_class)
        })
    };

    let has_invoke_prc_false = |scan_class: &str, scan_method: &str| {
        doc.ops.iter().any(|op| {
            matches!(op, DbpOp::InvokeConstBool {
                scan_class: sc,
                scan_method: Some(sm),
                target_class: tc,
                target_method: tm,
                value: false,
                ..
            } if sc.as_str() == scan_class
                && sm.as_str() == scan_method
                && tc.as_str() == "Lcom/lenovo/common/utils/LenovoUtils;"
                && tm == "isPrcVersion")
        })
    };

    assert!(has_bool_method(
        "Lcom/android/settings/notification/AlarmRingtonePreferenceController;",
        "isAvailable"
    ));
    assert!(has_int_status(
        "Lcom/lenovo/settings/zen/NotifiFreePreferenceController;"
    ));
    assert!(has_invoke_row(
        "Lcom/android/systemui/shade/ShadeHeaderController$onViewAttached$2;",
        "onClick",
        "Lcom/android/systemui/utils/XSystemUtil;"
    ));
    assert!(has_invoke_row(
        "Lcom/lenovo/settings/keyboard/ThreeFingerTapDetailFragment;",
        "getCandidates",
        "Lcom/lenovo/common/utils/LenovoUtils;"
    ));
    assert!(has_invoke_row(
        "Lcom/lenovo/settings/keyboard/ThreeFingerTapDetailFragment;",
        "getDefaultKey",
        "Lcom/lenovo/common/utils/LenovoUtils;"
    ));
    assert!(has_invoke_row(
        "Lcom/lenovo/settings/keyboard/AppQuickSettingsFragment;",
        "buildCandidates",
        "Lcom/lenovo/common/utils/LenovoUtils;"
    ));
    assert!(has_invoke_row(
        "Lcom/lenovo/pen/bt/ui/tail/QuickSettingDataManager;",
        "buildCandidates",
        "Lcom/lenovo/pen/cap/util/SystemProps;"
    ));
    assert!(has_invoke_row(
        "Lcom/lenovo/pen/cap/util/Features;",
        "isSupportCircleToSearch",
        "Lcom/lenovo/pen/cap/util/SystemProps;"
    ));
    assert!(doc.ops.iter().any(|op| {
        matches!(op, DbpOp::MethodCodeRedirect {
            class: c,
            method: m,
            donor_class: d,
            donor_method: dm,
            ..
        } if c.as_str() == "Lcom/lenovo/settings/applications/specialaccess/TurnScreenOnPreferenceController;"
            && m == "getAvailabilityStatus"
            && d.as_str() == "Lcom/lenovo/settings/battery/ZuiBatteryOverheatPreferenceController;"
            && dm == "getAvailabilityStatus")
    }));

    assert!(doc.ops.iter().any(|op| {
        matches!(op, DbpOp::MethodConstInt {
            class: c,
            method: m,
            value,
            ..
        } if c.as_str() == "Lcom/lenovo/settings/system/taskbar/TaskbarSearchBarController;"
            && m == "getAvailabilityStatus"
            && *value == 3)
    }));
    assert!(has_bool_method(
        "Lcom/lenovo/settings/advancedfeatures/LabFeaturePreferenceController;",
        "isFocusModeEnable"
    ));
    assert!(has_bool_method(
        "Lcom/lenovo/settings/homepage/controller/TopLevelAdvancedPreferenceController;",
        "isFocusModeEnable"
    ));
    assert!(has_invoke_prc_false(
        "Lcom/lenovo/settings/battery/ZuiPowerSavingDuringSleepController;",
        "isSupport"
    ));
}
