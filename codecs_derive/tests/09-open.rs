#![allow(non_camel_case_types, dead_code)]

use asn1_codecs_derive::{AperCodec, UperCodec};

#[derive(Debug, AperCodec, UperCodec, Eq, PartialEq)]
#[asn(type = "INTEGER", lb = "0", ub = "65535")]
pub struct ProtocolIE_ID(u16);

#[derive(Debug, AperCodec, UperCodec, Eq, PartialEq)]
#[asn(type = "ENUMERATED", lb = "0", ub = "2")]
pub struct Criticality(u8);
impl Criticality {
    const REJECT: u8 = 0u8;
    const IGNORE: u8 = 1u8;
    const NOTIFY: u8 = 2u8;
}

#[derive(Debug, AperCodec, UperCodec, Eq, PartialEq)]
#[asn(type = "INTEGER", lb = "0", ub = "255")]
pub struct Routing_ID(u8);

#[derive(Debug, AperCodec, UperCodec, Eq, PartialEq)]
#[asn(type = "INTEGER", lb = "0", ub = "4294967295")]
pub struct MME_UE_S1AP_ID(u32);

#[derive(Debug, AperCodec, UperCodec, Eq, PartialEq)]
#[asn(type = "OCTET-STRING")]
pub struct LPPa_PDU(Vec<u8>);

#[derive(Debug, AperCodec, UperCodec, Eq, PartialEq)]
#[asn(type = "INTEGER", lb = "0", ub = "16777215")]
pub struct ENB_UE_S1AP_ID(u32);

#[derive(Debug, AperCodec, UperCodec, Eq, PartialEq)]
#[asn(type = "ENUMERATED", extensible = false, lb = "0", ub = "1")]
pub struct GUAMIType(pub u8);
impl GUAMIType {
    pub const NATIVE: u8 = 0u8;
    pub const MAPPED: u8 = 1u8;
}

#[derive(Debug, AperCodec, UperCodec, Eq, PartialEq)]
#[asn(type = "OPEN")]
pub enum UplinkUEAssociatedLPPaTransportprotocolIEsItemvalue {
    #[asn(key = 8)]
    ENB_UE_S1AP_ID(ENB_UE_S1AP_ID),
    #[asn(key = 147)]
    LPPa_PDU(LPPa_PDU),
    #[asn(key = 0)]
    MME_UE_S1AP_ID(MME_UE_S1AP_ID),
    #[asn(key = 148)]
    Routing_ID(Routing_ID),
    #[asn(key = 176)]
    Id_GUAMIType(GUAMIType),
    UnknownOpenType {
        key: i128,
        value: Vec<u8>,
        decode_error: Option<String>,
    },
}

#[derive(Debug, AperCodec, UperCodec, Eq, PartialEq)]
#[asn(type = "SEQUENCE", extensible = false)]
pub struct UplinkUEAssociatedLPPaTransportprotocolIEsItem {
    #[asn(key_field = true)]
    pub id: ProtocolIE_ID,
    pub criticality: Criticality,
    pub value: UplinkUEAssociatedLPPaTransportprotocolIEsItemvalue,
}

#[derive(Debug, AperCodec, UperCodec, Eq, PartialEq)]
#[asn(
    type = "SEQUENCE-OF",
    sz_extensible = false,
    sz_lb = "0",
    sz_ub = "65535"
)]
pub struct ProtocolIEs(pub Vec<UplinkUEAssociatedLPPaTransportprotocolIEsItem>);

#[derive(Debug, AperCodec, UperCodec, Eq, PartialEq)]
#[asn(
    type = "SEQUENCE-OF",
    sz_extensible = false,
    sz_lb = "1",
    sz_ub = "256"
)]
pub struct UplinkUEAssociatedLPPaTransportprotocolList(
    pub Vec<UplinkUEAssociatedLPPaTransportprotocolItem>,
);

#[derive(Debug, AperCodec, UperCodec, Eq, PartialEq)]
#[asn(type = "SEQUENCE", extensible = false, optional_fields = 1)]
pub struct UplinkUEAssociatedLPPaTransportprotocolItem {
    #[asn(optional_idx = 0)]
    pub ie_extensions: Option<UplinkUEAssociatedLPPaTransportprotocolIEsItem>,
}

fn main() {
    eprintln!("Open");
}

#[cfg(test)]
mod tests {
    use super::*;
    use asn1_codecs::aper::AperCodec;
    use asn1_codecs::PerCodecData;

    /// Test whether encoding and then decoding a list of optional extensions that include an open
    /// enumeration type results in the same object.
    ///
    /// This function was added because of a bug that appeared in
    /// #[126](https://github.com/ystero-dev/hampi/issues/126).
    #[test]
    fn test_encode_decode_open_type() {
        let original_test_value = UplinkUEAssociatedLPPaTransportprotocolList(vec![
            UplinkUEAssociatedLPPaTransportprotocolItem {
                ie_extensions: Some(UplinkUEAssociatedLPPaTransportprotocolIEsItem {
                    id: ProtocolIE_ID(176),
                    criticality: Criticality(0),
                    value: UplinkUEAssociatedLPPaTransportprotocolIEsItemvalue::Id_GUAMIType(
                        GUAMIType(0),
                    ),
                }),
            },
            UplinkUEAssociatedLPPaTransportprotocolItem {
                ie_extensions: Some(UplinkUEAssociatedLPPaTransportprotocolIEsItem {
                    id: ProtocolIE_ID(176),
                    criticality: Criticality(0),
                    value: UplinkUEAssociatedLPPaTransportprotocolIEsItemvalue::Id_GUAMIType(
                        GUAMIType(0),
                    ),
                }),
            },
        ]);
        let mut test_value_encoded = PerCodecData::new_aper();
        original_test_value
            .aper_encode(&mut test_value_encoded)
            .unwrap();

        let test_value_decoded =
            UplinkUEAssociatedLPPaTransportprotocolList::aper_decode(&mut test_value_encoded)
                .unwrap();
        assert_eq!(original_test_value, test_value_decoded);
    }

    #[test]
    fn unknown_open_type_is_preserved_and_following_ie_decodes() {
        let original = ProtocolIEs(vec![
            UplinkUEAssociatedLPPaTransportprotocolIEsItem {
                id: ProtocolIE_ID(65_000),
                criticality: Criticality(Criticality::IGNORE),
                value: UplinkUEAssociatedLPPaTransportprotocolIEsItemvalue::UnknownOpenType {
                    key: 65_000,
                    value: vec![0xde, 0xad, 0xbe, 0xef],
                    decode_error: None,
                },
            },
            UplinkUEAssociatedLPPaTransportprotocolIEsItem {
                id: ProtocolIE_ID(176),
                criticality: Criticality(Criticality::REJECT),
                value: UplinkUEAssociatedLPPaTransportprotocolIEsItemvalue::Id_GUAMIType(
                    GUAMIType(GUAMIType::NATIVE),
                ),
            },
        ]);
        let mut encoded = PerCodecData::new_aper();
        original.aper_encode(&mut encoded).unwrap();

        let decoded = ProtocolIEs::aper_decode(&mut encoded).unwrap();

        assert_eq!(decoded, original);
    }

    #[test]
    fn malformed_known_open_type_falls_back_to_raw_and_following_ie_decodes() {
        let original = ProtocolIEs(vec![
            UplinkUEAssociatedLPPaTransportprotocolIEsItem {
                // 176 is known, but its empty value cannot decode GUAMIType.
                id: ProtocolIE_ID(176),
                criticality: Criticality(Criticality::IGNORE),
                value: UplinkUEAssociatedLPPaTransportprotocolIEsItemvalue::UnknownOpenType {
                    key: 176,
                    value: Vec::new(),
                    decode_error: None,
                },
            },
            UplinkUEAssociatedLPPaTransportprotocolIEsItem {
                id: ProtocolIE_ID(176),
                criticality: Criticality(Criticality::REJECT),
                value: UplinkUEAssociatedLPPaTransportprotocolIEsItemvalue::Id_GUAMIType(
                    GUAMIType(GUAMIType::MAPPED),
                ),
            },
        ]);
        let mut encoded = PerCodecData::new_aper();
        original.aper_encode(&mut encoded).unwrap();

        let decoded = ProtocolIEs::aper_decode(&mut encoded).unwrap();

        match &decoded.0[0].value {
            UplinkUEAssociatedLPPaTransportprotocolIEsItemvalue::UnknownOpenType {
                key,
                value,
                decode_error,
            } => {
                assert_eq!(*key, 176);
                assert!(value.is_empty());
                assert!(decode_error.is_some());
            }
            other => panic!("expected raw fallback, got {:?}", other),
        }
        assert_eq!(decoded.0[1], original.0[1]);
    }

    #[test]
    fn known_open_type_with_trailing_octet_falls_back_to_raw() {
        let original = ProtocolIEs(vec![
            UplinkUEAssociatedLPPaTransportprotocolIEsItem {
                id: ProtocolIE_ID(176),
                criticality: Criticality(Criticality::IGNORE),
                value: UplinkUEAssociatedLPPaTransportprotocolIEsItemvalue::UnknownOpenType {
                    key: 176,
                    value: vec![0, 0xff],
                    decode_error: None,
                },
            },
            UplinkUEAssociatedLPPaTransportprotocolIEsItem {
                id: ProtocolIE_ID(176),
                criticality: Criticality(Criticality::REJECT),
                value: UplinkUEAssociatedLPPaTransportprotocolIEsItemvalue::Id_GUAMIType(
                    GUAMIType(GUAMIType::MAPPED),
                ),
            },
        ]);
        let mut encoded = PerCodecData::new_aper();
        original.aper_encode(&mut encoded).unwrap();
        let decoded = ProtocolIEs::aper_decode(&mut encoded).unwrap();

        match &decoded.0[0].value {
            UplinkUEAssociatedLPPaTransportprotocolIEsItemvalue::UnknownOpenType {
                key,
                value,
                decode_error,
            } => {
                assert_eq!(*key, 176);
                assert_eq!(value, &vec![0, 0xff]);
                assert!(decode_error
                    .as_deref()
                    .is_some_and(|error| error.contains("trailing bits")));
            }
            other => panic!("expected trailing-data fallback, got {:?}", other),
        }
        assert_eq!(decoded.0[1], original.0[1]);
    }
}
