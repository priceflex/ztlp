use ztlp_proto::http_injector::derive_zone_from_device_name;

#[test]
fn explicit_record_zone_takes_precedence() {
    assert_eq!(
        derive_zone_from_device_name(Some("custom.ztlp"), "laptop-a1b2.example.ztlp"),
        "custom.ztlp"
    );
}

#[test]
fn empty_or_missing_record_zone_derives_from_standard_device_name() {
    assert_eq!(
        derive_zone_from_device_name(None, "laptop-a1b2.example.ztlp"),
        "example.ztlp"
    );
    assert_eq!(
        derive_zone_from_device_name(Some(""), "laptop-a1b2.example.ztlp"),
        "example.ztlp"
    );
    assert_eq!(
        derive_zone_from_device_name(Some("   "), "laptop-a1b2.example.ztlp"),
        "example.ztlp"
    );
}

#[test]
fn derives_multi_label_subzone_from_device_name() {
    assert_eq!(
        derive_zone_from_device_name(None, "workstation-1.eng.example.ztlp"),
        "eng.example.ztlp"
    );
}

#[test]
fn derives_single_label_zone_and_rejects_malformed_device_names() {
    assert_eq!(derive_zone_from_device_name(None, "laptop.ztlp"), "ztlp");
    assert_eq!(derive_zone_from_device_name(None, "localhost"), "");
    assert_eq!(derive_zone_from_device_name(None, ".example.ztlp"), "");
    assert_eq!(derive_zone_from_device_name(None, "laptop."), "");
    assert_eq!(
        derive_zone_from_device_name(None, "laptop.example.ztlp."),
        ""
    );
    assert_eq!(derive_zone_from_device_name(None, ""), "");
}
