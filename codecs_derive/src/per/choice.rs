//! `APER`/`UPER` code generation for ASN.1 CHOICE types.

use proc_macro::TokenStream;
use quote::quote;

use crate::attrs::{parse_fld_meta_as_codec_params, TyCodecParams};

struct ChoiceTokens {
    root_decode: Vec<proc_macro2::TokenStream>,
    extension_decode: Vec<proc_macro2::TokenStream>,
    encode: Vec<proc_macro2::TokenStream>,
    unknown_decode: Option<proc_macro2::TokenStream>,
}

pub(super) fn generate_per_codec_for_asn_choice(
    ast: &syn::DeriveInput,
    params: &TyCodecParams,
    aligned: bool,
) -> proc_macro::TokenStream {
    let name = &ast.ident;

    let (
        codec_path,
        codec_new_perdata_path,
        codec_from_slice_path,
        codec_encode_fn,
        codec_decode_fn,
        ty_encode_path,
        ty_decode_path,
    ) = if aligned {
        (
            quote!(asn1_codecs::aper::AperCodec),
            quote!(asn1_codecs::PerCodecData::new_aper),
            quote!(asn1_codecs::PerCodecData::from_slice_aper),
            quote!(aper_encode),
            quote!(aper_decode),
            quote!(asn1_codecs::aper::encode::encode_choice_idx),
            quote!(asn1_codecs::aper::decode::decode_choice_idx),
        )
    } else {
        (
            quote!(asn1_codecs::uper::UperCodec),
            quote!(asn1_codecs::PerCodecData::new_uper),
            quote!(asn1_codecs::PerCodecData::from_slice_uper),
            quote!(uper_encode),
            quote!(uper_decode),
            quote!(asn1_codecs::uper::encode::encode_choice_idx),
            quote!(asn1_codecs::uper::decode::decode_choice_idx),
        )
    };
    let lb = params.lb.as_ref().unwrap().value().parse::<i128>().unwrap();
    let ub = params.ub.as_ref().unwrap().value().parse::<i128>().unwrap();
    let ext = params.ext.as_ref();

    let variant_tokens = generate_choice_variant_tokens_using_attrs(
        ast,
        lb,
        ub,
        ext,
        codec_new_perdata_path,
        codec_from_slice_path,
        codec_encode_fn.clone(),
        codec_decode_fn.clone(),
        ty_encode_path,
    );
    let tokens = match variant_tokens {
        Ok(tokens) => tokens,
        Err(error) => return error.to_compile_error().into(),
    };

    let root_decode = tokens.root_decode;
    let extension_decode = tokens.extension_decode;
    let encode = tokens.encode;
    let unknown_decode = tokens.unknown_decode.unwrap_or_else(|| {
        quote! {
            Err(asn1_codecs::PerCodecError::new(
                asn1_codecs::PerCodecErrorCause::Generic,
                format!(
                    "CHOICE extension index {} not in compiled schema (preserved {} bytes but no UnknownExtension variant is declared)",
                    idx,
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

                let (idx, extended) = #ty_decode_path(data, #lb, #ub, #ext)?;
                if !extended {
                    match idx {
                        #(#root_decode)*
                        _ => Err(asn1_codecs::PerCodecError::new(
                            asn1_codecs::PerCodecErrorCause::Generic,
                            format!("Index {} is not a valid CHOICE root index", idx).as_str(),
                        )),
                    }
                } else {
                    // Every CHOICE addition is encoded as an open type.  Consume it into an
                    // isolated decoder so an unknown or partially decoded addition cannot move
                    // the parent cursor into the following SEQUENCE field.
                    let value = data.read_open_type()?;
                    match idx {
                        #(#extension_decode)*
                        _ => #unknown_decode,
                    }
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

    TokenStream::from(tokens)
}

#[allow(clippy::too_many_arguments)]
fn generate_choice_variant_tokens_using_attrs(
    ast: &syn::DeriveInput,
    lb: i128,
    ub: i128,
    ext: Option<&syn::LitBool>,
    codec_new_perdata_path: proc_macro2::TokenStream,
    codec_from_slice_path: proc_macro2::TokenStream,
    codec_encode_fn: proc_macro2::TokenStream,
    codec_decode_fn: proc_macro2::TokenStream,
    choice_encode_path: proc_macro2::TokenStream,
) -> Result<ChoiceTokens, syn::Error> {
    let mut root_decode = Vec::new();
    let mut extension_decode = Vec::new();
    let mut encode = Vec::new();
    let mut unknown_decode = None;
    let mut errors = Vec::new();

    if let syn::Data::Enum(ref data) = ast.data {
        let has_unknown_extension = data
            .variants
            .iter()
            .any(|variant| variant.ident == "UnknownExtension");
        for variant in &data.variants {
            let variant_ident = &variant.ident;

            // The ASN.1 compiler adds this data-carrying catch-all only to extensible CHOICEs.
            // A named variant avoids inventing a typed schema value while retaining both the
            // extension index and the opaque open-type bytes for JSON/debugging and re-encoding.
            if variant_ident == "UnknownExtension" {
                match &variant.fields {
                    syn::Fields::Named(fields)
                        if fields.named.iter().any(|field| {
                            field
                                .ident
                                .as_ref()
                                .map(|ident| ident == "index")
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
                                index: idx,
                                value: asn1_codecs::OpenTypeValue::from_open_type_bytes(value),
                                decode_error: None,
                            })
                        });
                        encode.push(quote! {
                            Self::#variant_ident { index, value, decode_error: _ } => {
                                #choice_encode_path(data, #lb, #ub, #ext, *index, true)?;
                                data.write_open_type(
                                    asn1_codecs::OpenTypeValue::complete_open_type_bytes(value)?,
                                )
                            }
                        });
                    }
                    _ => errors.push(syn::Error::new_spanned(
                        variant,
                        "UnknownExtension must contain `index`, `value`, and `decode_error` fields",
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
            let is_extended = codec_params
                .extended
                .as_ref()
                .map(syn::LitBool::value)
                .unwrap_or(false);

            let syn::Fields::Unnamed(fields) = &variant.fields else {
                errors.push(syn::Error::new_spanned(
                    variant,
                    "Unsupported CHOICE variant type",
                ));
                continue;
            };
            if fields.unnamed.len() != 1 {
                errors.push(syn::Error::new_spanned(
                    variant,
                    "Unsupported CHOICE variant type",
                ));
                continue;
            }
            let ty = &fields.unnamed.first().unwrap().ty;

            if is_extended {
                let decode_value = if has_unknown_extension {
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
                                        "Failed to decode known CHOICE extension ",
                                        stringify!(#variant_ident),
                                        "; preserving raw open type: {:?}",
                                    ),
                                    error,
                                );
                                Ok(Self::UnknownExtension {
                                    index: idx,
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
                extension_decode.push(quote! {
                    #key => {
                        let mut inner = #codec_from_slice_path(&value);
                        #decode_value
                    }
                });
                encode.push(quote! {
                    Self::#variant_ident(ref v) => {
                        #choice_encode_path(data, #lb, #ub, #ext, #key, true)?;
                        let mut inner = #codec_new_perdata_path();
                        v.#codec_encode_fn(&mut inner)?;
                        data.write_open_type(&inner.into_bytes())
                    }
                });
            } else {
                root_decode.push(quote! {
                    #key => Ok(Self::#variant_ident(#ty::#codec_decode_fn(data)?)),
                });
                encode.push(quote! {
                    Self::#variant_ident(ref v) => {
                        #choice_encode_path(data, #lb, #ub, #ext, #key, false)?;
                        v.#codec_encode_fn(data)
                    }
                });
            }
        }
    }

    if let Some((first, others)) = errors.split_first_mut() {
        for error in others {
            first.combine(error.clone());
        }
        Err(first.clone())
    } else {
        Ok(ChoiceTokens {
            root_decode,
            extension_decode,
            encode,
            unknown_decode,
        })
    }
}
