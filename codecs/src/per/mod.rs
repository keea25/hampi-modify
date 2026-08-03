#![allow(dead_code)]
//! ASN.1 PER Encoding

pub mod error;

pub mod aper;

pub mod uper;

pub(crate) mod common;

pub use error::Error as PerCodecError;
pub use error::ErrorCause as PerCodecErrorCause;

use bitvec::prelude::*;
use std::convert::TryFrom;

/// Structure representing a PER Codec.
///
/// While En(De)coding ASN.1 Types using the APER encoding scheme, the encoded data is stored in a
/// `BitVec`.
#[derive(Default, Debug)]
pub struct PerCodecData {
    bits: BitVec<u8, Msb0>,
    decode_offset: usize,
    key: Option<i128>,
    aligned: bool,
}

impl PerCodecData {
    /// Default `PerCodecData` for AperCodec
    pub fn new_aper() -> Self {
        Self {
            aligned: true,
            bits: BitVec::with_capacity(1024),
            ..Self::default()
        }
    }

    /// Default `PerCodecData` for UperCodec
    pub fn new_uper() -> Self {
        Self {
            bits: BitVec::with_capacity(1024),
            ..Self::default()
        }
    }

    /// Create Our `PerCodecData` Structure from a slice of u8 for AperCodec
    pub fn from_slice_aper(bytes: &[u8]) -> Self {
        Self::from_slice_internal(bytes, true)
    }

    /// Create Our `PerCodecData` Structure from a slice of u8 for UperCodec
    pub fn from_slice_uper(bytes: &[u8]) -> Self {
        Self::from_slice_internal(bytes, false)
    }

    fn from_slice_internal(bytes: &[u8], aligned: bool) -> Self {
        Self {
            bits: BitSlice::<_, _>::from_slice(bytes).to_bitvec(),
            decode_offset: 0,
            key: None,
            aligned,
        }
    }

    /// Get's the inner buffer as a `Vec<u8>` consuming the struct.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bits.into()
    }

    /// Align to 8 bit boundry during decode.
    pub fn decode_align(&mut self) -> Result<(), PerCodecError> {
        if self.decode_offset > self.bits.len() {
            return Err(PerCodecError::new(
                PerCodecErrorCause::BufferTooShort,
                "perCodec:DecodeError:Alignment offset is past the end of the bitstream",
            ));
        }
        if self.decode_offset & 0x7 == 0 {
            return Ok(());
        }

        let padding = 8 - (self.decode_offset & 0x7_usize);
        let available = self.bits.len().saturating_sub(self.decode_offset);
        if available < padding {
            return Err(PerCodecError::new(
                PerCodecErrorCause::BufferTooShort,
                format!(
                    "PerCodec:DecodeError:Requested {} padding bits at offset {}, Remaining bits {}",
                    padding, self.decode_offset, available
                ),
            ));
        }
        let end = self.decode_offset.checked_add(padding).ok_or_else(|| {
            PerCodecError::new(
                PerCodecErrorCause::BufferTooShort,
                "perCodec:DecodeError:Alignment offset overflow",
            )
        })?;
        let padding_bits = &self.bits[self.decode_offset..end];
        log::trace!("Aligning Codec Buffer with {} bits", padding);

        if !padding_bits.iter().all(|b| b == false) {
            // Issue 117: Sometimes the sender doesn't send the bits correctly.
            // Accept it but log.
            log::warn!(
                "{} Padding bits {} at Offset {} not all '0'",
                padding,
                padding_bits,
                self.decode_offset
            );
            self.decode_offset = end;
            Ok(())
            /* Err(PerCodecError::new(
                PerCodecErrorCause::InvalidAlignment,
                format!(
                    "{} Padding bits at Offset {} not all '0'.",
                    remaining, self.decode_offset,
                )
                .as_str(),
            )) */
        } else {
            self.decode_offset = end;
            Ok(())
        }
    }

    fn decode_bool(&mut self) -> Result<bool, PerCodecError> {
        if self.decode_offset >= self.bits.len() {
            return Err(PerCodecError::new(
                PerCodecErrorCause::BufferTooShort,
                "perCodec:DecodeError:End of Bitstream reached while trying to decode bool.",
            ));
        }
        let bit = *self.bits.get(self.decode_offset).as_deref().unwrap();
        self.advance_maybe_err(1, true)?;

        Ok(bit)
    }

    fn decode_bits_as_integer(&mut self, bits: usize, signed: bool) -> Result<i128, PerCodecError> {
        let remaining = self.bits.len() - self.decode_offset;
        if remaining < bits {
            Err(PerCodecError::new(
                PerCodecErrorCause::BufferTooShort,
                format!(
                    "PerCodec:DecodeError:Requested Bits to decode {}, Remaining bits {}",
                    bits, remaining
                )
                .as_str(),
            ))
        } else {
            log::trace!(
                "Decoding Bits as Integer. offset: {}, bits: {}",
                self.decode_offset,
                bits
            );
            let value = if !signed {
                if bits == 0 {
                    0_i128
                } else if bits > 128 {
                    return Err(PerCodecError::new(
                        PerCodecErrorCause::Generic,
                        format!(
                            "For an unsigned number, requested bits {} not supported!",
                            bits
                        ),
                    ));
                } else {
                    let unsigned_value =
                        self.bits[self.decode_offset..self.decode_offset + bits].load_be::<u128>();
                    match i128::try_from(unsigned_value) {
                        Ok(v) => v,
                        Err(_) => {
                            return Err(PerCodecError::new(
                                PerCodecErrorCause::Generic,
                                format!(
                                    "Unsigned value {} exceeded signed bounds for 128-bit integer!",
                                    unsigned_value
                                ),
                            ))
                        }
                    }
                }
            } else {
                match bits {
                    8 => {
                        let inner = self.bits[self.decode_offset..self.decode_offset + bits]
                            .load_be::<u128>() as i8;
                        inner as i128
                    }
                    16 => {
                        let inner = self.bits[self.decode_offset..self.decode_offset + bits]
                            .load_be::<u128>() as i16;
                        inner as i128
                    }
                    24 => {
                        let inner = self.bits[self.decode_offset..self.decode_offset + bits]
                            .load_be::<u32>();
                        let inner = if self.bits[self.decode_offset] {
                            // Bit is 1 negative no.
                            inner | 0xFF000000
                        } else {
                            inner & 0x00FFFFFF
                        };
                        let inner = inner as i32;
                        inner as i128
                    }
                    32 => {
                        let inner = self.bits[self.decode_offset..self.decode_offset + bits]
                            .load_be::<u128>() as i32;
                        inner as i128
                    }
                    40 => {
                        let inner = self.bits[self.decode_offset..self.decode_offset + bits]
                            .load_be::<u64>();
                        let inner = if self.bits[self.decode_offset] {
                            // Bit is 1 negative no.
                            inner | 0xFFFFFF0000000000
                        } else {
                            inner & 0x000000FFFFFFFFFF
                        };
                        let inner = inner as i64;
                        inner as i128
                    }
                    48 => {
                        let inner = self.bits[self.decode_offset..self.decode_offset + bits]
                            .load_be::<u64>();
                        let inner = if self.bits[self.decode_offset] {
                            // Bit is 1 negative no.
                            inner | 0xFFFF000000000000
                        } else {
                            inner & 0x0000FFFFFFFFFFFF
                        };
                        let inner = inner as i64;
                        inner as i128
                    }
                    56 => {
                        let inner = self.bits[self.decode_offset..self.decode_offset + bits]
                            .load_be::<u64>();
                        let inner = if self.bits[self.decode_offset] {
                            // Bit is 1 negative no.
                            inner | 0xFF00000000000000
                        } else {
                            inner & 0x00FFFFFFFFFFFFFF
                        };
                        let inner = inner as i64;
                        inner as i128
                    }
                    64 => {
                        let inner = self.bits[self.decode_offset..self.decode_offset + bits]
                            .load_be::<u128>() as i64;
                        inner as i128
                    }
                    128 => self.bits[self.decode_offset..self.decode_offset + bits]
                        .load_be::<u128>() as i128,
                    _ => {
                        return Err(
                            PerCodecError::new(
                                PerCodecErrorCause::Generic,
                                format!(
                                    "For a signed number in 2's compliment form, requested bits {} not supported!",
                                    bits)));
                    }
                }
            };
            log::trace!("Decoded Value: {:?}", value);
            self.advance_maybe_err(bits, false)?;
            Ok(value)
        }
    }

    /// Advance the decode offset by a given number of bits.
    /// If there are not enough bits remaining, the behaviour depends on the `ignore` argument.
    /// -  If `true`, the offset is advanced to the end of the buffer, and Ok is returned.
    /// -  If `false`, the offset is left unchanged, and Err is returned.
    pub fn advance_maybe_err(&mut self, bits: usize, ignore: bool) -> Result<(), PerCodecError> {
        let offset = self.decode_offset.checked_add(bits);
        if !matches!(offset, Some(offset) if offset <= self.bits.len()) {
            if ignore {
                self.decode_offset = self.bits.len()
            } else {
                let remaining = self.bits.len().saturating_sub(self.decode_offset);
                return Err(PerCodecError::new(
                    PerCodecErrorCause::BufferTooShort,
                    format!(
                        "PerCodec:DecodeError:Requested Bits to advance {}, Remaining bits {}",
                        bits, remaining
                    )
                    .as_str(),
                ));
            }
        } else if let Some(offset) = offset {
            self.decode_offset = offset;
        }
        Ok(())
    }

    fn get_bit(&self) -> Result<bool, PerCodecError> {
        if self.decode_offset >= self.bits.len() {
            return Err(PerCodecError::new(
                PerCodecErrorCause::BufferTooShort,
                format!(
                    "PerCodec:GetBitError:Requested Bit {}, Remaining bits {}",
                    self.decode_offset,
                    self.bits.len() - self.decode_offset
                )
                .as_str(),
            ));
        }
        let bit = *self.bits.get(self.decode_offset).as_deref().unwrap();
        Ok(bit)
    }

    fn get_bitvec(&mut self, length: usize) -> Result<BitVec<u8, Msb0>, PerCodecError> {
        let end = self.decode_offset.checked_add(length);
        if !matches!(end, Some(end) if end <= self.bits.len()) {
            return Err(PerCodecError::new(
                PerCodecErrorCause::BufferTooShort,
                format!(
                    "PerCodec:GetBitError:Requested Bit {}, Remaining bits {}",
                    length,
                    self.bits.len().saturating_sub(self.decode_offset)
                )
                .as_str(),
            ));
        }
        let end = end.expect("range was checked above");
        let bv = BitVec::from_bitslice(&self.bits[self.decode_offset..end]);
        self.advance_maybe_err(length, true)?;

        Ok(bv)
    }

    fn get_bytes(&mut self, length: usize) -> Result<Vec<u8>, PerCodecError> {
        let length = length.checked_mul(8).ok_or_else(|| {
            PerCodecError::new(
                PerCodecErrorCause::BufferTooShort,
                "PerCodec:GetBitError:Requested byte length overflows bit length",
            )
        })?;
        let end = self.decode_offset.checked_add(length);
        if !matches!(end, Some(end) if end <= self.bits.len()) {
            return Err(PerCodecError::new(
                PerCodecErrorCause::BufferTooShort,
                format!(
                    "PerCodec:GetBitError:Requested Bits {}, Remaining bits {}",
                    length,
                    self.bits.len().saturating_sub(self.decode_offset)
                )
                .as_str(),
            ));
        }
        let end = end.expect("range was checked above");
        let mut bv = self.bits[self.decode_offset..end].to_bitvec();
        bv.force_align();
        self.advance_maybe_err(length, true)?;
        Ok(BitVec::into_vec(bv))
    }

    pub fn get_inner(&self) -> Result<Vec<u8>, PerCodecError> {
        Ok(BitVec::into_vec(self.bits.to_bitvec()))
    }

    /// Get's the current `key` value.
    ///
    /// This value will be used by a decoder to determine which 'decode' function is to be called
    /// (for example in an `enum`, it will be used to determine which `variant` of the `enum` will
    /// be decoded.
    pub fn get_key(&self) -> Option<i128> {
        self.key
    }

    /// Sets the current `key` value.
    ///
    /// During decoding 'open' types, the 'key' used to decode the type further is determined by a
    /// `key_value` field. ie. a field with attribute `key_value` set in a struct (derived from a
    /// SEQUENCE ASN.1 type.) This value is passed to the 'decoder' logic further through `set_key`
    /// function, which updates the internal state of the decoder data.
    pub fn set_key(&mut self, key: i128) {
        let _ = self.key.replace(key);
    }

    /// Dump current 'offset'.
    #[inline]
    pub fn dump(&self) {
        log::trace!("PerCodecData: offset: {}", self.decode_offset);
    }

    #[inline]
    pub fn dump_encode(&self) {
        log::trace!("PerCodecData: current_len : {}", self.bits.len());
    }

    /// Reserve certain bits at the current `offset`.
    #[inline]
    pub fn reserve(&mut self, count: usize) {
        self.bits.reserve(count);
        self.decode_offset = count;
    }

    /// `seek` pointer to the offset in the internal buffer
    #[inline]
    pub fn seek(&mut self, offset: usize) {
        self.decode_offset = offset;
    }

    pub fn swap_bits(&mut self, other: &mut BitSlice<u8, Msb0>, offset: usize) {
        self.bits[offset..other.len() + offset].swap_with_bitslice(other);
    }

    pub fn set_bit(&mut self, index: usize, value: bool) {
        self.bits.set(index, value);
    }
    // Encoding functions.

    /// Encode a bool.
    fn encode_bool(&mut self, value: bool) {
        self.bits.push(value);
    }

    /// Add bits to the encoding buffer.
    #[inline]
    fn append_bits(&mut self, bits: &BitSlice<u8, Msb0>) {
        self.bits.extend_from_bitslice(bits);
    }

    /// Byte align the encoding buffer by padding with zero bits.
    fn align(&mut self) {
        let remaining = 8 - (self.bits.len() & 0x7_usize);
        if remaining < 8 {
            self.bits.resize(self.bits.len() + remaining, false);
        }
    }

    /// Get the length of the data in bytes
    /// This is useful when encoding an open type.
    pub fn length_in_bytes(&self) -> usize {
        self.bits.len().div_ceil(8)
    }

    /// Append one encoding to another preserving byte alignment.
    /// This is useful when encoding an open type.
    pub fn append_aligned(&mut self, other: &mut Self) {
        self.align();
        other.align();
        self.append_bits(&other.bits)
    }

    /// Read an APER/UPER open type value while preserving its encoded content bytes.
    ///
    /// An open type may use fragmented length determinants, so this method consumes every
    /// fragment and concatenates only the content octets.  Keeping the bytes lets generated
    /// decoders retain unknown schema additions without losing alignment for following fields.
    pub fn read_open_type(&mut self) -> Result<Vec<u8>, PerCodecError> {
        let mut value = Vec::new();
        loop {
            let length = common::decode::decode_length_determinent_common(
                self,
                None,
                None,
                false,
                self.aligned,
            )?;
            value.try_reserve(length).map_err(|_| {
                PerCodecError::new(
                    PerCodecErrorCause::Generic,
                    format!("unable to reserve {length} octets for an open type fragment"),
                )
            })?;
            value.extend(self.get_bytes(length)?);
            if length < 16_384 {
                break;
            }
        }
        Ok(value)
    }

    /// Encode content octets as an APER/UPER open type value.
    pub fn write_open_type(&mut self, value: &[u8]) -> Result<(), PerCodecError> {
        let mut offset = 0usize;
        let mut remaining = value.len();

        // X.691 11.9 fragments values in one-to-four 16K blocks. A final short (possibly
        // zero-length) determinant terminates the fragmented series.
        while remaining >= 16_384 {
            let blocks = (remaining / 16_384).min(4);
            if self.aligned {
                self.align();
            }
            let determinant = 0xc0 | blocks as u8;
            self.append_bits(determinant.view_bits::<Msb0>());
            let chunk_length = blocks * 16_384;
            self.append_bits(value[offset..offset + chunk_length].view_bits::<Msb0>());
            offset += chunk_length;
            remaining -= chunk_length;
        }

        common::encode::encode_length_determinent_common(
            self,
            None,
            None,
            false,
            remaining,
            self.aligned,
        )?;
        self.append_bits(value[offset..].view_bits::<Msb0>());
        Ok(())
    }

    /// Skip an APER/UPER open type value (length determinant + content bytes).
    /// Returns the number of content bytes skipped.
    pub fn skip_open_type(&mut self) -> Result<usize, PerCodecError> {
        let mut total = 0usize;
        loop {
            let length = common::decode::decode_length_determinent_common(
                self,
                None,
                None,
                false,
                self.aligned,
            )?;
            let bits = length.checked_mul(8).ok_or_else(|| {
                PerCodecError::new(
                    PerCodecErrorCause::Generic,
                    "open type fragment length overflow",
                )
            })?;
            self.advance_maybe_err(bits, false)?;
            total = total.checked_add(length).ok_or_else(|| {
                PerCodecError::new(
                    PerCodecErrorCause::Generic,
                    "open type total length overflow",
                )
            })?;
            if length < 16_384 {
                return Ok(total);
            }
        }
    }

    /// Verify that an isolated open-type decoder consumed its value, allowing only the zero
    /// padding needed to complete the final octet.
    pub fn validate_open_type_consumed(&self) -> Result<(), PerCodecError> {
        if self.decode_offset > self.bits.len() {
            return Err(PerCodecError::new(
                PerCodecErrorCause::BufferTooShort,
                "open type decoder advanced past the end of its value",
            ));
        }
        let remaining = &self.bits[self.decode_offset..];
        if remaining.len() > 7 {
            return Err(PerCodecError::new(
                PerCodecErrorCause::Generic,
                format!(
                    "open type decoder left {} trailing bits after a successful decode",
                    remaining.len()
                ),
            ));
        }
        if remaining.iter().any(|bit| *bit) {
            return Err(PerCodecError::new(
                PerCodecErrorCause::Generic,
                "open type decoder left non-zero padding bits",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod open_type_tests {
    use super::*;

    fn fixture(length: usize) -> Vec<u8> {
        (0..length).map(|index| (index % 251) as u8).collect()
    }

    #[test]
    fn aper_open_type_round_trips_fragmented_values() {
        for length in [0, 1, 16_383, 16_384, 20_000, 65_536, 70_000] {
            let value = fixture(length);
            let mut data = PerCodecData::new_aper();
            data.encode_bool(true);
            data.write_open_type(&value).unwrap();

            assert!(data.decode_bool().unwrap());
            assert_eq!(data.read_open_type().unwrap(), value);
        }
    }

    #[test]
    fn uper_open_type_round_trips_fragmented_values() {
        for length in [0, 1, 16_383, 16_384, 20_000, 65_536, 70_000] {
            let value = fixture(length);
            let mut data = PerCodecData::new_uper();
            data.encode_bool(true);
            data.write_open_type(&value).unwrap();

            assert!(data.decode_bool().unwrap());
            assert_eq!(data.read_open_type().unwrap(), value);
        }
    }

    #[test]
    fn aper_alignment_on_a_truncated_non_byte_aligned_buffer_returns_an_error() {
        let mut data = PerCodecData::new_aper();
        data.encode_bool(true);
        assert!(data.decode_bool().unwrap());

        let error = data.decode_align().unwrap_err();

        assert!(matches!(error.cause, PerCodecErrorCause::BufferTooShort));
        assert_eq!(data.decode_offset, 1);
    }

    #[test]
    fn aper_open_type_after_a_truncated_prefix_returns_an_error() {
        let mut data = PerCodecData::new_aper();
        data.encode_bool(true);
        assert!(data.decode_bool().unwrap());

        let error = data.read_open_type().unwrap_err();

        assert!(matches!(error.cause, PerCodecErrorCause::BufferTooShort));
        assert_eq!(data.decode_offset, 1);
    }
}
