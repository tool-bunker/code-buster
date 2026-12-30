mod interpolations;
pub(crate) use interpolations::executable_source;
pub(crate) mod rules;

// The caller supplies the byte offset of the opening quote.
pub(crate) fn python_string_end(bytes: &[u8], start: usize) -> usize {
    let quote = bytes[start];
    let width = if bytes[start..].starts_with(&[quote; 3]) {
        3
    } else {
        1
    };
    let mut index = start + width;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index = (index + 2).min(bytes.len()),
            _ if bytes[index..].starts_with(&[quote; 3][..width]) => return index + width,
            b'\n' if width == 1 => return index,
            _ => index += 1,
        }
    }
    index
}
