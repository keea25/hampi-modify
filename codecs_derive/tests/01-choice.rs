use asn1_codecs_derive::{AperCodec, UperCodec};

#[derive(Debug, PartialEq, AperCodec, UperCodec)]
#[asn(type = "INTEGER", lb = "0", ub = "255")]
struct X(u8);

#[derive(Debug, PartialEq, AperCodec, UperCodec)]
#[asn(type = "CHOICE", extensible = true, lb = "0", ub = "0")]
enum TestEnum {
    #[asn(key = 0, extended = false)]
    Root(X),
    #[asn(key = 0, extended = true)]
    Addition(X),
    UnknownExtension {
        index: i128,
        value: Vec<u8>,
        decode_error: Option<String>,
    },
}

#[derive(Debug, PartialEq, AperCodec, UperCodec)]
#[asn(type = "SEQUENCE", extensible = false)]
struct Envelope {
    choice: TestEnum,
    after: X,
}

fn main() {
    eprintln!("Choice");
}

#[cfg(test)]
mod tests {
    use super::*;
    use asn1_codecs::{aper::AperCodec as _, uper::UperCodec as _, PerCodecData};

    #[test]
    fn aper_known_addition_decodes_before_following_field() {
        let original = Envelope {
            choice: TestEnum::Addition(X(23)),
            after: X(77),
        };
        let mut encoded = PerCodecData::new_aper();
        original.aper_encode(&mut encoded).unwrap();
        let decoded = Envelope::aper_decode(&mut encoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn aper_unknown_addition_is_preserved_before_following_field() {
        let original = Envelope {
            choice: TestEnum::UnknownExtension {
                index: 7,
                value: vec![0xde, 0xad, 0xbe, 0xef],
                decode_error: None,
            },
            after: X(77),
        };
        let mut encoded = PerCodecData::new_aper();
        original.aper_encode(&mut encoded).unwrap();
        let decoded = Envelope::aper_decode(&mut encoded).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn malformed_known_addition_falls_back_to_raw_and_preserves_following_field() {
        // Index 0 is a compiled addition, but an empty open type cannot decode X. The generated
        // catch-all retains it instead of aborting the surrounding SEQUENCE.
        let original = Envelope {
            choice: TestEnum::UnknownExtension {
                index: 0,
                value: Vec::new(),
                decode_error: None,
            },
            after: X(88),
        };
        let mut encoded = PerCodecData::new_aper();
        original.aper_encode(&mut encoded).unwrap();
        let decoded = Envelope::aper_decode(&mut encoded).unwrap();
        assert_eq!(decoded.after, original.after);
        match decoded.choice {
            TestEnum::UnknownExtension {
                index,
                value,
                decode_error,
            } => {
                assert_eq!(index, 0);
                assert!(value.is_empty());
                assert!(decode_error.is_some());
            }
            other => panic!("expected raw fallback, got {:?}", other),
        }
    }

    #[test]
    fn known_addition_with_trailing_octet_falls_back_to_raw() {
        let original = Envelope {
            choice: TestEnum::UnknownExtension {
                index: 0,
                value: vec![23, 0xff],
                decode_error: None,
            },
            after: X(89),
        };
        let mut encoded = PerCodecData::new_aper();
        original.aper_encode(&mut encoded).unwrap();
        let decoded = Envelope::aper_decode(&mut encoded).unwrap();

        assert_eq!(decoded.after, X(89));
        match decoded.choice {
            TestEnum::UnknownExtension {
                index,
                value,
                decode_error,
            } => {
                assert_eq!(index, 0);
                assert_eq!(value, vec![23, 0xff]);
                assert!(decode_error
                    .as_deref()
                    .is_some_and(|error| error.contains("trailing bits")));
            }
            other => panic!("expected trailing-data fallback, got {:?}", other),
        }
    }

    #[test]
    fn uper_unknown_addition_is_preserved_before_following_field() {
        let original = Envelope {
            choice: TestEnum::UnknownExtension {
                index: 65,
                value: vec![0xca, 0xfe],
                decode_error: None,
            },
            after: X(91),
        };
        let mut encoded = PerCodecData::new_uper();
        original.uper_encode(&mut encoded).unwrap();
        let decoded = Envelope::uper_decode(&mut encoded).unwrap();
        assert_eq!(decoded, original);
    }
}
