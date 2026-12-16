//! Organization name and city in vcr/assets/assets/default.index.yaml
//! use whitespaceOrExact and Cologne phonetics. Preserve the tag's order
//! of removing vowels and collapsing repeated digits.
use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};

// Latin characters without canonical decomposition. Adapted from
// go-diacritics.v2 v2.0.3. See licenses/Regis24-MIT.txt.
fn latin(c: char) -> char {
    match c {
        'ᶏ' | 'ⱥ' => 'a',
        'ƀ' | 'ƃ' | 'ɓ' | 'ᵬ' | 'ᶀ' => 'b',
        'ƈ' | 'ȼ' | 'ɕ' => 'c',
        'đ' | 'ƌ' | 'ȡ' | 'ɖ' | 'ɗ' | 'ᵭ' | 'ᶁ' | 'ᶑ' => 'd',
        'ɇ' | 'ᶒ' | 'ⱸ' => 'e',
        'ƒ' | 'ᵮ' | 'ᶂ' => 'f',
        'ǥ' | 'ɠ' | 'ᶃ' => 'g',
        'ħ' | 'ɦ' | 'ⱨ' => 'h',
        'ɨ' | 'ᶖ' | 'ɉ' | 'ʝ' | 'ƴ' | 'ɏ' | 'ỿ' => 'i',
        'ƙ' | 'ᶄ' | 'ⱪ' | 'ꝁ' | 'ꝃ' | 'ꝅ' => 'k',
        'ł' | 'ƚ' | 'ȴ' | 'ɫ' | 'ɬ' | 'ɭ' | 'ᶅ' | 'ⱡ' | 'ꝉ' => 'l',
        'ɱ' | 'ᵯ' | 'ᶆ' => 'm',
        'ƞ' | 'ȵ' | 'ɲ' | 'ɳ' | 'ᵰ' | 'ᶇ' => 'n',
        'ø' | 'ⱺ' | 'ꝋ' | 'ꝍ' => 'o',
        'ƥ' | 'ᵱ' | 'ᵽ' | 'ᶈ' | 'ꝑ' | 'ꝓ' | 'ꝕ' => 'p',
        'ɋ' | 'ʠ' | 'ꝗ' | 'ꝙ' => 'q',
        'ɍ' | 'ɼ' | 'ɽ' | 'ɾ' | 'ᵲ' | 'ᵳ' | 'ᶉ' | 'ꝛ' => 'r',
        'ȿ' | 'ʂ' | 'ᵴ' | 'ᶊ' => 's',
        'ŧ' | 'ƫ' | 'ƭ' | 'ȶ' | 'ʈ' | 'ᵵ' | 'ⱦ' => 't',
        'ʉ' | 'ᶙ' => 'u',
        'ʋ' | 'ᶌ' | 'ⱱ' | 'ⱴ' | 'ꝟ' | 'ⱳ' => 'f',
        'ᶍ' => 'x',
        'ƶ' | 'ȥ' | 'ɀ' | 'ʐ' | 'ʑ' | 'ᵶ' | 'ᶎ' | 'ⱬ' => 'z',
        _ => c,
    }
}

pub(super) fn code(text: &str) -> String {
    let normalized: String = text
        .to_lowercase()
        .replace('ß', "ss")
        .chars()
        .map(latin)
        .nfd()
        .filter(|c| !is_combining_mark(*c))
        .collect();
    let mut letters = normalized.replace("ph", "f");
    letters.retain(|c| c.is_ascii_lowercase());
    let bytes = letters.as_bytes();
    let mut output = String::with_capacity(bytes.len());
    let mut previous = 0;
    for (i, &c) in bytes.iter().enumerate() {
        let next = bytes.get(i + 1).copied().unwrap_or_default();
        let digit = match c {
            b'a' | b'e' | b'i' | b'j' | b'o' | b'u' | b'y' if output.is_empty() => '0',
            b'b' | b'p' => '1',
            b'd' | b't' if !b"csz".contains(&next) => '2',
            b'f' | b'v' | b'w' => '3',
            b'g' | b'k' | b'q' => '4',
            b'c' if i == 0 && b"ahkloqrux".contains(&next) => '4',
            b'c' if !b"sz".contains(&previous) && b"ahkoqux".contains(&next) => '4',
            b'l' => '5',
            b'm' | b'n' => '6',
            b'r' => '7',
            b'x' => {
                if !b"ckq".contains(&previous) && !output.ends_with('4') {
                    output.push('4')
                }
                '8'
            }
            b'c' | b'd' | b's' | b't' | b'z' => '8',
            _ => {
                previous = c;
                continue;
            }
        };
        if !output.ends_with(digit) {
            output.push(digit)
        }
        previous = c;
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn phonetic_organization_search() {
        for names in [
            &["Caresoft B.V.", "Karesoft BV", "Càresoft B.V."][..],
            &["Straße", "Strasse"],
            &["Fysio", "Physio", "Visio"],
            &["Care", "Kare", "C_re", "C.re"],
            &["Köln", "Køln", "Koeln"],
        ] {
            for name in names {
                assert_eq!(code(name), code(names[0]), "{name}")
            }
        }
        assert_eq!(code("Caresoft B.V."), "4783213");
        assert_ne!(code("Care"), code("Caresoft"));
        assert_ne!(code("Caretown"), code("Caresoft"));
    }
}
