//! `APER`/`UPER` code generation for ASN.1 OPEN types.

use quote::quote;

use crate::attrs::{parse_fld_meta_as_codec_params, TyCodecParams};

struct OpenTypeTokens {
    decode: Vec<proc_macro2::TokenStream>,
    encode: Vec<proc_macro2::TokenStream>,
    unknown_decode: Option<proc_macro2::TokenStream>,
}

pub(super) fn generate_per_codec_for_asn_open_type(
    ast: &syn::DeriveInput,
    _params: &TyCodecParams,
    aligned: bool,
) -> proc_macro::TokenStream {
    let name = &ast.ident;

    let (
        codec_path,
        codec_new_perdata_path,
        codec_from_slice_path,
        codec_encode_fn,
        codec_decode_fn,
    ) = if aligned {
        (
            quote!(asn1_codecs::aper::AperCodec),
            quote!(asn1_codecs::PerCodecData::new_aper),
            quote!(asn1_codecs::PerCodecData::from_slice_aper),
            quote!(aper_encode),
            quote!(aper_decode),
        )
    } else {
        (
            quote!(asn1_codecs::uper::UperCodec),
            quote!(asn1_codecs::PerCodecData::new_uper),
            quote!(asn1_codecs::PerCodecData::from_slice_uper),
            quote!(uper_encode),
            quote!(uper_decode),
        )
    };
    let tokens = match generate_open_type_variant_tokens_using_attrs(
        ast,
        codec_new_perdata_path,
        codec_from_slice_path,
        codec_encode_fn.clone(),
        codec_decode_fn.clone(),
    ) {
        Ok(tokens) => tokens,
        Err(error) => return error.to_compile_error().into(),
    };
    let decode = tokens.decode;
    let encode = tokens.encode;
    let unknown_decode = tokens.unknown_decode.unwrap_or_else(|| {
        quote! {
            Err(asn1_codecs::PerCodecError::new(
                asn1_codecs::PerCodecErrorCause::Generic,
                format!(
                    "OPEN type key {} not found (preserved {} bytes but no UnknownOpenType variant is declared)",
                    key,
                    value.len(),
                )
                .as_str(),
            ))
        }
    });

    let tokens = quote! {
        impl #codec_path for #name {
            type Output = Self;

            fn #codec_decode_fn(
                data: &mut asn1_codecs::PerCodecData,
            ) -> Result<Self::Output, asn1_codecs::PerCodecError> {
                log::trace!(concat!("decode: ", stringify!(#name)));

                let key = data.get_key().ok_or_else(|| {
                    asn1_codecs::PerCodecError::new(
                        asn1_codecs::PerCodecErrorCause::Generic,
                        "Decoding OPEN Type, but `key` is not determined!",
                    )
                })?;

                // Consume the complete envelope before decoding its contents.  This both bounds
                // known decoders to the advertised length and leaves the parent cursor on the
                // next IE when the key is newer than the compiled object set.
                let value = data.read_open_type()?;
                match key {
                    #(#decode)*
                    _ => #unknown_decode,
                }
            }

            fn #codec_encode_fn(
                &self,
                data: &mut asn1_codecs::PerCodecData,
            ) -> Result<(), asn1_codecs::PerCodecError> {
                log::trace!(concat!("encode: ", stringify!(#name)));

                match self {
                    #(#encode)*
                }
            }
        }
    };

    tokens.into()
}

fn generate_open_type_variant_tokens_using_attrs(
    ast: &syn::DeriveInput,
    codec_new_perdata_path: proc_macro2::TokenStream,
    codec_from_slice_path: proc_macro2::TokenStream,
    codec_encode_fn: proc_macro2::TokenStream,
    codec_decode_fn: proc_macro2::TokenStream,
) -> Result<OpenTypeTokens, syn::Error> {
    let mut decode = Vec::new();
    let mut encode = Vec::new();
    let mut unknown_decode = None;
    let mut errors = Vec::new();

    if let syn::Data::Enum(ref data) = ast.data {
        let has_unknown_open_type = data
            .variants
            .iter()
            .any(|variant| variant.ident == "UnknownOpenType");
        for variant in &data.variants {
            let variant_ident = &variant.ident;
            if variant_ident == "UnknownOpenType" {
                match &variant.fields {
                    syn::Fields::Named(fields)
                        if fields.named.iter().any(|field| {
                            field
                                .ident
                                .as_ref()
                                .map(|ident| ident == "key")
                                .unwrap_or(false)
                        }) && fields.named.iter().any(|field| {
                            field
                                .ident
                                .as_ref()
                                .map(|ident| ident == "value")
                                .unwrap_or(false)
                        }) && fields.named.iter().any(|field| {
                            field
                                .ident
                                .as_ref()
                                .map(|ident| ident == "decode_error")
                                .unwrap_or(false)
                        }) =>
                    {
                        unknown_decode = Some(quote! {
                            Ok(Self::#variant_ident {
                                key,
                                value: asn1_codecs::OpenTypeValue::from_open_type_bytes(value),
                                decode_error: None,
                            })
                        });
                        encode.push(quote! {
                            Self::#variant_ident { key: _, value, decode_error: _ } => {
                                data.write_open_type(
                                    asn1_codecs::OpenTypeValue::complete_open_type_bytes(value)?,
                                )
                            }
                        });
                    }
                    _ => errors.push(syn::Error::new_spanned(
                        variant,
                        "UnknownOpenType must contain `key`, `value`, and `decode_error` fields",
                    )),
                }
                continue;
            }

            let codec_params = match parse_fld_meta_as_codec_params(&variant.attrs) {
                Ok(params) => params,
                Err(error) => {
                    errors.push(error);
                    continue;
                }
            };
            let Some(key) = codec_params.key.as_ref() else {
                errors.push(syn::Error::new_spanned(
                    variant,
                    "Missing Key for the variant. Please provide `#[asn(key = <int>)]` attribute.",
                ));
                continue;
            };
            let syn::Fields::Unnamed(fields) = &variant.fields else {
                errors.push(syn::Error::new_spanned(
                    variant,
                    "Unsupported OPEN type variant",
                ));
                continue;
            };
            if fields.unnamed.len() != 1 {
                errors.push(syn::Error::new_spanned(
                    variant,
                    "Unsupported OPEN type variant",
                ));
                continue;
            }
            let ty = &fields.unnamed.first().unwrap().ty;

            let decode_value = if has_unknown_open_type {
                quote! {
                    let decoded = #ty::#codec_decode_fn(&mut inner).and_then(|decoded| {
                        inner.validate_open_type_consumed()?;
                        Ok(decoded)
                    });
                    match decoded {
                        Ok(decoded) => Ok(Self::#variant_ident(decoded)),
                        Err(error) => {
                            log::warn!(
                                concat!(
                                    "Failed to decode known OPEN type ",
                                    stringify!(#variant_ident),
                                    "; preserving raw value: {:?}",
                                ),
                                error,
                            );
                            Ok(Self::UnknownOpenType {
                                key,
                                value: asn1_codecs::OpenTypeValue::from_open_type_bytes(value),
                                decode_error: Some(format!("{:?}", error)),
                            })
                        }
                    }
                }
            } else {
                quote! {
                    let decoded = #ty::#codec_decode_fn(&mut inner)?;
                    inner.validate_open_type_consumed()?;
                    Ok(Self::#variant_ident(decoded))
                }
            };
            decode.push(quote! {
                #key => {
                    let mut inner = #codec_from_slice_path(&value);
                    inner.set_key(key);
                    #decode_value
                }
            });
            encode.push(quote! {
                Self::#variant_ident(ref v) => {
                    let mut inner = #codec_new_perdata_path();
                    v.#codec_encode_fn(&mut inner)?;
                    data.write_open_type(&inner.into_bytes())
                }
            });
        }
    }

    if let Some((first, others)) = errors.split_first_mut() {
        for error in others {
            first.combine(error.clone());
        }
        Err(first.clone())
    } else {
        Ok(OpenTypeTokens {
            decode,
            encode,
            unknown_decode,
        })
    }
}
