//! Pure-Rust proxy bypass matcher, PAC helper primitives, and proxy routing rule evaluator.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

use crate::error::NetCfgError;
use crate::types::{ProxyActionKind, ProxyDecision, ProxyRule, ProxyRuleKind};

const MAX_GLOB_WORK_STEPS: usize = 2_000_000;

/// Matches `text` against a PAC shell wildcard expression `pattern` supporting `*` and `?`.
///
/// Splits the pattern into `*`-delimited literal/`?` segments and uses linear-time substring
/// scanning (`str::find`) so long `*`-heavy inputs never suffer quadratic backtracking.
pub fn sh_exp_match(text: &str, pattern: &str) -> bool {
    sh_exp_match_inner(text, pattern, None).unwrap_or(false)
}

/// Bounded variant of [`sh_exp_match`] that enforces a deterministic work budget and returns an
/// explicit [`NetCfgError::InvalidInput`] instead of silently returning `false` on adversarial
/// `?`-dense patterns.
pub fn try_sh_exp_match(text: &str, pattern: &str) -> Result<bool, NetCfgError> {
    let mut remaining_steps = MAX_GLOB_WORK_STEPS;
    sh_exp_match_inner(text, pattern, Some(&mut remaining_steps))
}

fn consume_glob_steps(budget: &mut Option<&mut usize>, steps: usize) -> Result<(), NetCfgError> {
    if let Some(rem) = budget.as_deref_mut() {
        if *rem < steps {
            return Err(NetCfgError::InvalidInput(
                "wildcard pattern match exceeded work budget".to_owned(),
            ));
        }
        *rem -= steps;
    }
    Ok(())
}

fn match_segment_at_start<'a>(
    text: &'a str,
    segment: &str,
    budget: &mut Option<&mut usize>,
) -> Result<Option<&'a str>, NetCfgError> {
    let mut t_chars = text.chars();
    for pc in segment.chars() {
        consume_glob_steps(budget, 1)?;
        let Some(tc) = t_chars.next() else {
            return Ok(None);
        };
        if pc != '?' && pc != tc {
            return Ok(None);
        }
    }
    Ok(Some(t_chars.as_str()))
}

fn match_segment_at_end<'a>(
    text: &'a str,
    segment: &str,
    budget: &mut Option<&mut usize>,
) -> Result<Option<&'a str>, NetCfgError> {
    let mut t_chars = text.chars();
    for pc in segment.chars().rev() {
        consume_glob_steps(budget, 1)?;
        let Some(tc) = t_chars.next_back() else {
            return Ok(None);
        };
        if pc != '?' && pc != tc {
            return Ok(None);
        }
    }
    Ok(Some(t_chars.as_str()))
}

fn find_segment_in_text<'a>(
    text: &'a str,
    segment: &str,
    budget: &mut Option<&mut usize>,
) -> Result<Option<&'a str>, NetCfgError> {
    if segment.is_empty() {
        return Ok(Some(text));
    }
    // Fast path: pure literal segment uses Rust std's linear-time Two-Way `str::find`.
    if !segment.contains('?') {
        consume_glob_steps(budget, text.len().saturating_add(segment.len()))?;
        return Ok(text.find(segment).map(|idx| &text[idx + segment.len()..]));
    }

    // Charge budget upfront before allocating or scanning `segment`/`text`.
    consume_glob_steps(budget, segment.len().saturating_add(text.len()))?;
    let seg_chars: Vec<char> = segment.chars().collect();
    // Pick the longest contiguous non-'?' anchor inside the segment in linear O(M) time.
    let mut best_anchor: Option<(usize, usize, usize, usize)> = None; // (char_offset, char_len, byte_start, byte_end)
    let mut cur_char_start: Option<usize> = None;
    let mut cur_byte_start = 0usize;
    let mut cur_char_len = 0usize;
    for (ci, (bi, ch)) in segment.char_indices().enumerate() {
        if ch != '?' {
            if cur_char_start.is_none() {
                cur_char_start = Some(ci);
                cur_byte_start = bi;
                cur_char_len = 0;
            }
            cur_char_len += 1;
            let byte_end = bi + ch.len_utf8();
            let replace = best_anchor
                .map(|(_, best_len, _, _)| cur_char_len > best_len)
                .unwrap_or(true);
            if replace && let Some(cs) = cur_char_start {
                best_anchor = Some((cs, cur_char_len, cur_byte_start, byte_end));
            }
        } else {
            cur_char_start = None;
            cur_char_len = 0;
        }
    }

    // All-`?` segment: matches the first `seg_chars.len()` characters if available.
    let Some((anchor_char_off, _, anchor_b_start, anchor_b_end)) = best_anchor else {
        consume_glob_steps(budget, seg_chars.len())?;
        let mut iter = text.chars();
        for _ in 0..seg_chars.len() {
            if iter.next().is_none() {
                return Ok(None);
            }
        }
        return Ok(Some(iter.as_str()));
    };

    let anchor = &segment[anchor_b_start..anchor_b_end];
    let text_chars: Vec<(usize, char)> = text.char_indices().collect();
    if text_chars.len() < seg_chars.len() {
        return Ok(None);
    }

    // Map byte offsets to char indices via binary search on `text_chars`.
    let mut search_byte = 0usize;
    while search_byte <= text.len() {
        let Some(rel_byte) = text[search_byte..].find(anchor) else {
            consume_glob_steps(budget, text.len().saturating_sub(search_byte))?;
            return Ok(None);
        };
        let abs_byte = search_byte + rel_byte;
        consume_glob_steps(budget, rel_byte.saturating_add(anchor.len()))?;
        let Ok(anchor_pos) = text_chars.binary_search_by_key(&abs_byte, |&(b, _)| b) else {
            break;
        };
        if anchor_pos >= anchor_char_off {
            let candidate_start = anchor_pos - anchor_char_off;
            if candidate_start + seg_chars.len() <= text_chars.len() {
                let mut matched = true;
                for (offset, &pc) in seg_chars.iter().enumerate() {
                    consume_glob_steps(budget, 1)?;
                    if pc != '?' && text_chars[candidate_start + offset].1 != pc {
                        matched = false;
                        break;
                    }
                }
                if matched {
                    let end_idx = candidate_start + seg_chars.len();
                    let next_byte = if end_idx < text_chars.len() {
                        text_chars[end_idx].0
                    } else {
                        text.len()
                    };
                    return Ok(Some(&text[next_byte..]));
                }
            }
        }
        // Advance past the start of this anchor occurrence by one char.
        if let Some((_, ch)) = text_chars.get(anchor_pos) {
            search_byte = abs_byte + ch.len_utf8();
        } else {
            break;
        }
    }
    Ok(None)
}

fn sh_exp_match_inner(
    text: &str,
    pattern: &str,
    mut budget: Option<&mut usize>,
) -> Result<bool, NetCfgError> {
    // Charge upfront proportional to input + pattern bytes BEFORE splitting or scanning so
    // adversarial patterns (such as millions of consecutive `*`) cannot amplify memory or CPU.
    consume_glob_steps(&mut budget, text.len().saturating_add(pattern.len()))?;

    let Some((first, after_first)) = pattern.split_once('*') else {
        let Some(rem) = match_segment_at_start(text, pattern, &mut budget)? else {
            return Ok(false);
        };
        return Ok(rem.is_empty());
    };

    let mut slice = text;

    // Anchor leading segment when pattern does not begin with `*`.
    if !first.is_empty() {
        let Some(rest) = match_segment_at_start(slice, first, &mut budget)? else {
            return Ok(false);
        };
        slice = rest;
    }

    // Split trailing segment (if any) without collecting intermediate `*` segments into a Vec.
    let (middle, last) = match after_first.rsplit_once('*') {
        Some((mid, tail)) => (mid, tail),
        None => ("", after_first),
    };

    // Anchor trailing segment when pattern does not end with `*`.
    if !last.is_empty() {
        let Some(rest) = match_segment_at_end(slice, last, &mut budget)? else {
            return Ok(false);
        };
        slice = rest;
    }

    // Greedily locate each non-empty middle segment from left to right via a zero-allocation iterator.
    for seg in middle.split('*') {
        if seg.is_empty() {
            continue;
        }
        let Some(rest) = find_segment_in_text(slice, seg, &mut budget)? else {
            return Ok(false);
        };
        slice = rest;
    }

    Ok(true)
}

/// Case-insensitive shell wildcard matcher used internally for host glob rules, supporting both
/// Punycode and Unicode IDN labels (including wildcards inside non-ASCII labels like `büch*.example`),
/// sharing a single caller-supplied work budget across multi-rule evaluations.
fn try_sh_exp_match_ascii_icase_with_budget(
    text: &str,
    pattern: &str,
    budget: &mut Option<&mut usize>,
) -> Result<bool, NetCfgError> {
    consume_glob_steps(budget, text.len().saturating_add(pattern.len()))?;
    let norm_text = normalize_host(text);
    let has_mixed_unicode_wildcard = pattern
        .trim()
        .trim_end_matches('.')
        .split('.')
        .any(|label| !label.is_ascii() && (label.contains('*') || label.contains('?')));
    if has_mixed_unicode_wildcard {
        let unicode_text = decode_idn_host_unicode(&norm_text, budget)?;
        let unicode_pattern = decode_idn_host_unicode(pattern.trim().trim_end_matches('.'), budget)?;
        return sh_exp_match_inner(&unicode_text, &unicode_pattern, budget.as_deref_mut());
    }
    let norm_pattern = normalize_glob_pattern(pattern);
    sh_exp_match_inner(&norm_text, &norm_pattern, budget.as_deref_mut())
}

fn sh_exp_match_ascii_icase(text: &str, pattern: &str) -> bool {
    let norm_text = normalize_host(text);
    let has_mixed_unicode_wildcard = pattern
        .trim()
        .trim_end_matches('.')
        .split('.')
        .any(|label| !label.is_ascii() && (label.contains('*') || label.contains('?')));
    if has_mixed_unicode_wildcard {
        let Ok(unicode_text) = decode_idn_host_unicode(&norm_text, &mut None) else {
            return false;
        };
        let Ok(unicode_pattern) = decode_idn_host_unicode(pattern.trim().trim_end_matches('.'), &mut None)
        else {
            return false;
        };
        return sh_exp_match(&unicode_text, &unicode_pattern);
    }
    let norm_pattern = normalize_glob_pattern(pattern);
    sh_exp_match(&norm_text, &norm_pattern)
}

fn decode_idn_host_unicode(host: &str, budget: &mut Option<&mut usize>) -> Result<String, NetCfgError> {
    let mut labels = Vec::new();
    for label in host.split('.') {
        consume_glob_steps(budget, label.len().max(1))?;
        let lower = label.to_lowercase();
        if let Some(encoded) = lower.strip_prefix("xn--")
            && let Some(decoded) = punycode_decode_label(encoded, budget)?
        {
            labels.push(decoded.to_lowercase());
        } else {
            labels.push(lower);
        }
    }
    Ok(labels.join("."))
}

/// Decodes a single RFC 3492 Punycode label payload (after stripping `"xn--"`), enforcing DNS-safe
/// label bounds and charging any shared glob work budget to prevent quadratic `Vec::insert` stalls.
fn punycode_decode_label(
    input: &str,
    budget: &mut Option<&mut usize>,
) -> Result<Option<String>, NetCfgError> {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    const SKEW: u32 = 38;
    const DAMP: u32 = 700;
    const INITIAL_BIAS: u32 = 72;
    const INITIAL_N: u32 = 128;
    const MAX_PUNYCODE_LABEL_LEN: usize = 256;

    // RFC 1035 DNS labels are at most 63 bytes; rejecting oversized payloads prevents quadratic
    // decoding work on untrusted wildcard rules.
    if input.len() > MAX_PUNYCODE_LABEL_LEN {
        return Ok(None);
    }

    let (basic_part, ext_part) = match input.rfind('-') {
        Some(pos) => (&input[..pos], &input[pos + 1..]),
        None => ("", input),
    };
    if !basic_part.is_ascii() || !ext_part.is_ascii() {
        return Ok(None);
    }
    let mut output: Vec<char> = basic_part.chars().collect();
    let mut n = INITIAL_N;
    let mut i: u32 = 0;
    let mut bias = INITIAL_BIAS;
    let bytes = ext_part.as_bytes();
    let mut idx = 0usize;

    while idx < bytes.len() {
        if output.len() >= MAX_PUNYCODE_LABEL_LEN {
            return Ok(None);
        }
        let old_i = i;
        let mut w: u32 = 1;
        let mut k = BASE;
        loop {
            if idx >= bytes.len() {
                return Ok(None);
            }
            consume_glob_steps(budget, 1)?;
            let b = bytes[idx];
            idx += 1;
            let digit = match b {
                b'a'..=b'z' => u32::from(b - b'a'),
                b'A'..=b'Z' => u32::from(b - b'A'),
                b'0'..=b'9' => u32::from(b - b'0') + 26,
                _ => return Ok(None),
            };
            let Some(mul) = digit.checked_mul(w) else {
                return Ok(None);
            };
            let Some(next_i) = i.checked_add(mul) else {
                return Ok(None);
            };
            i = next_i;
            let t = if k <= bias {
                TMIN
            } else if k >= bias + TMAX {
                TMAX
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            let Some(next_w) = w.checked_mul(BASE - t) else {
                return Ok(None);
            };
            w = next_w;
            let Some(next_k) = k.checked_add(BASE) else {
                return Ok(None);
            };
            k = next_k;
        }
        let Ok(out_len_plus1) = u32::try_from(output.len() + 1) else {
            return Ok(None);
        };
        let mut delta = if old_i == 0 {
            (i - old_i) / DAMP
        } else {
            (i - old_i) / 2
        };
        delta += delta / out_len_plus1;
        let mut k_adapt = 0u32;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k_adapt += BASE;
        }
        bias = k_adapt + ((BASE - TMIN + 1) * delta) / (delta + SKEW);

        let Some(next_n) = n.checked_add(i / out_len_plus1) else {
            return Ok(None);
        };
        n = next_n;
        i %= out_len_plus1;
        let Some(ch) = char::from_u32(n) else {
            return Ok(None);
        };
        consume_glob_steps(budget, output.len().saturating_add(1))?;
        output.insert(i as usize, ch);
        let Some(inc_i) = i.checked_add(1) else {
            return Ok(None);
        };
        i = inc_i;
    }

    Ok(Some(output.into_iter().collect()))
}

fn normalize_glob_pattern(pattern: &str) -> String {
    let trimmed = pattern.trim().trim_end_matches('.');
    trimmed
        .split('.')
        .map(|label| {
            if !label.is_ascii() && !label.contains('*') && !label.contains('?') {
                normalize_host(label)
            } else {
                label.to_ascii_lowercase()
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// Returns `true` if `host` belongs to `domain` (PAC `dnsDomainIs` semantics, case-insensitive).
///
/// For example:
/// - `dns_domain_is("www.example.com", ".example.com") == true`
/// - `dns_domain_is("example.com", "example.com") == true`
/// - `dns_domain_is("badexample.com", ".example.com") == false`
pub fn dns_domain_is(host: &str, domain: &str) -> bool {
    let host = normalize_host(host);
    let dom_trimmed = domain.trim().trim_end_matches('.');
    if host.is_empty() || dom_trimmed.is_empty() {
        return false;
    }
    if let Some(raw_suffix) = dom_trimmed.strip_prefix('.') {
        let suffix = normalize_host(raw_suffix);
        !suffix.is_empty()
            && host.len() > suffix.len()
            && host.ends_with(&suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        let dom = normalize_host(dom_trimmed);
        !dom.is_empty()
            && (host == dom
                || (host.len() > dom.len()
                    && host.ends_with(&dom)
                    && host.as_bytes()[host.len() - dom.len() - 1] == b'.'))
    }
}

/// Returns `true` if `host` contains no dots and is not a literal IPv6 address (PAC `isPlainHostName`).
pub fn is_plain_host_name(host: &str) -> bool {
    let normalized = normalize_host(host);
    !normalized.is_empty() && !normalized.contains('.') && !normalized.contains(':')
}

/// Returns `true` if `host` matches `hostdom` exactly or equals its unqualified hostname prefix
/// (PAC `localHostOrDomainIs` semantics).
///
/// For example:
/// - `local_host_or_domain_is("www.example.com", "www.example.com") == true`
/// - `local_host_or_domain_is("www", "www.example.com") == true`
/// - `local_host_or_domain_is("home.example.com", "www.example.com") == false`
pub fn local_host_or_domain_is(host: &str, hostdom: &str) -> bool {
    let h = normalize_host(host);
    let full = normalize_host(hostdom);
    if h.is_empty() || full.is_empty() {
        return false;
    }
    if h == full {
        return true;
    }
    if !h.contains('.')
        && let Some(rest) = full.strip_prefix(&h)
    {
        return rest.starts_with('.');
    }
    false
}

fn parse_ipv6_with_optional_zone(raw: &str) -> Option<Ipv6Addr> {
    let clean = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw.trim());
    if let Some((ip_part, zone)) = clean.split_once('%') {
        if zone.is_empty()
            || !zone
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return None;
        }
        return ip_part.parse::<Ipv6Addr>().ok();
    }
    clean.parse::<Ipv6Addr>().ok()
}

fn parse_ip_for_cidr(raw: &str) -> Option<IpAddr> {
    let clean = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw.trim());
    if clean.contains('%') {
        return parse_ipv6_with_optional_zone(clean).map(IpAddr::V6);
    }
    clean.parse::<IpAddr>().ok()
}

/// Checks whether IPv4 or IPv6 address `ip_str` falls within `cidr` (for example `"192.168.0.0/16"` or `"fc00::/7"`).
///
/// Accepts scoped IPv6 addresses (for example `"fe80::1%eth0"`) after validating the zone identifier.
pub fn is_in_cidr(ip_str: &str, cidr: &str) -> bool {
    let Some(ip) = parse_ip_for_cidr(ip_str) else {
        return false;
    };
    let Some((net_part, prefix_part)) = cidr.trim().split_once('/') else {
        return false;
    };
    let Ok(prefix_len) = prefix_part.trim().parse::<u32>() else {
        return false;
    };
    let Ok(net_ip) = normalize_host(net_part).parse::<IpAddr>() else {
        return false;
    };

    match (ip, net_ip) {
        (IpAddr::V4(addr), IpAddr::V4(net)) if prefix_len <= 32 => {
            let mask = if prefix_len == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix_len)
            };
            (u32::from(addr) & mask) == (u32::from(net) & mask)
        },
        (IpAddr::V6(addr), IpAddr::V6(net)) if prefix_len <= 128 => {
            let mask = if prefix_len == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix_len)
            };
            (u128::from(addr) & mask) == (u128::from(net) & mask)
        },
        _ => false,
    }
}

/// Checks whether `host_or_ip` falls within `pattern` using `mask` (PAC `isInNet` semantics).
///
/// Supports:
/// - IPv4 dotted netmask: `is_in_net("192.168.1.42", "192.168.0.0", "255.255.0.0")`
/// - IPv4/IPv6 CIDR in `pattern` (when `mask` is empty): `is_in_net("10.1.2.3", "10.0.0.0/8", "")`
/// - IPv6 netmask: `is_in_net("fe80::1", "fe80::", "ffc0::")`
pub fn is_in_net(host_or_ip: &str, pattern: &str, mask: &str) -> bool {
    let pattern_trimmed = pattern.trim();
    if pattern_trimmed.contains('/') && mask.trim().is_empty() {
        return is_in_cidr(host_or_ip, pattern_trimmed);
    }

    let Some(ip) = parse_ip_for_cidr(host_or_ip) else {
        return false;
    };
    let Ok(net) = normalize_host(pattern_trimmed).parse::<IpAddr>() else {
        return false;
    };
    let Ok(mask_ip) = normalize_host(mask).parse::<IpAddr>() else {
        return false;
    };

    match (ip, net, mask_ip) {
        (IpAddr::V4(a), IpAddr::V4(n), IpAddr::V4(m)) => {
            let mask_u32 = u32::from(m);
            (u32::from(a) & mask_u32) == (u32::from(n) & mask_u32)
        },
        (IpAddr::V6(a), IpAddr::V6(n), IpAddr::V6(m)) => {
            let mask_u128 = u128::from(m);
            (u128::from(a) & mask_u128) == (u128::from(n) & mask_u128)
        },
        _ => false,
    }
}

/// Returns `true` if `host_or_url` matches any entry in `bypass_list` (`no_proxy` / OS bypass rules).
///
/// Supported rule forms:
/// - `*` (bypass all hosts)
/// - `<local>` (plain hostnames without dots, `localhost`, `*.localhost`, `127.0.0.0/8`, `::1`)
/// - IPv4 and IPv6 CIDRs (`192.168.0.0/16`, `10.0.0.0/8`, `fc00::/7`)
/// - Exact IPv4 and IPv6 addresses (`127.0.0.1`, `::1`, `[::1]`)
/// - Leading-dot domain suffix (`.example.com` matches `example.com` and `a.example.com`)
/// - Wildcard subdomain (`*.example.com` matches `a.example.com` and `a.b.example.com`)
/// - Optional port restriction (`example.com:8080`, `[::1]:8080`, `127.0.0.1:8080`)
/// - General host globs (`192.168.*`, `*.corp.internal`)
pub fn should_bypass(host_or_url: &str, bypass_list: &[String]) -> bool {
    should_bypass_inner(host_or_url, bypass_list, false).unwrap_or(false)
}

/// Bounded variant of [`should_bypass`] that enforces a deterministic work budget on wildcard
/// bypass entries so untrusted callers cannot stall an execution thread.
pub fn try_should_bypass(host_or_url: &str, bypass_list: &[String]) -> Result<bool, NetCfgError> {
    should_bypass_inner(host_or_url, bypass_list, true)
}

fn parse_scoped_ipv6_exact(raw: &str) -> Option<(Ipv6Addr, &str)> {
    let clean = raw
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw.trim());
    let (ip_part, zone) = clean.split_once('%')?;
    if zone.is_empty()
        || !zone
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    let v6 = ip_part.parse::<Ipv6Addr>().ok()?;
    Some((v6, zone))
}

fn should_bypass_inner(
    host_or_url: &str,
    bypass_list: &[String],
    bounded: bool,
) -> Result<bool, NetCfgError> {
    let mut remaining_steps = MAX_GLOB_WORK_STEPS;
    let mut budget = bounded.then_some(&mut remaining_steps);
    consume_glob_steps(&mut budget, host_or_url.len())?;

    let Some((target_host, target_port)) = extract_host_and_port(host_or_url) else {
        return Ok(false);
    };
    let target_scoped_v6 = parse_scoped_ipv6_exact(&target_host).map(|(ip, z)| (ip, z.to_owned()));
    let target_ip = target_host.parse::<IpAddr>().ok();
    let target_cidr_ip = target_ip.or_else(|| parse_ip_for_cidr(&target_host));
    let target_is_local = is_local_target(&target_host, target_ip);

    for raw_entry in bypass_list {
        consume_glob_steps(&mut budget, raw_entry.len().max(1))?;
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return Ok(true);
        }
        if entry.eq_ignore_ascii_case("<local>") {
            if target_is_local {
                return Ok(true);
            }
            continue;
        }
        if entry.contains('/') {
            if let Some(ip) = target_cidr_ip
                && (is_in_cidr(&ip.to_string(), entry) || is_in_abbreviated_ipv4_cidr(ip, entry))
            {
                return Ok(true);
            }
            continue;
        }

        let Some((rule_host_raw, rule_port)) = split_rule_host_port(entry) else {
            continue;
        };
        if let Some(required_port) = rule_port
            && target_port != Some(required_port)
        {
            continue;
        }

        // Exact scoped IPv6 equality: compare canonical IPv6 address and case-sensitive zone ID
        // (Linux interface names are case-sensitive).
        if let Some((rule_v6, rule_zone)) = parse_scoped_ipv6_exact(rule_host_raw) {
            if let Some((ref target_v6, ref target_zone)) = target_scoped_v6
                && *target_v6 == rule_v6
                && target_zone == rule_zone
            {
                return Ok(true);
            }
            continue;
        }
        if target_scoped_v6.is_some() {
            // Scoped IPv6 target does not match non-scoped exact IP or domain suffix rules.
            continue;
        }

        let rule_host = rule_host_raw.to_ascii_lowercase();
        if rule_host.is_empty() {
            continue;
        }

        // Exact IP equality (normalizes IPv6 compressed forms like ::1 vs 0:0:0:0:0:0:0:1).
        if let (Some(t_ip), Ok(r_ip)) = (target_ip, normalize_host(&rule_host).parse::<IpAddr>()) {
            if t_ip == r_ip {
                return Ok(true);
            }
            continue;
        }

        // Leading dot `.example.com`: matches `example.com` and `sub.example.com` (standard NO_PROXY).
        if let Some(suffix) = rule_host.strip_prefix('.')
            && !suffix.contains('*')
            && !suffix.contains('?')
        {
            let suffix = normalize_host(suffix);
            if target_ip.is_none()
                && !suffix.is_empty()
                && (target_host == suffix
                    || (target_host.len() > suffix.len()
                        && target_host.ends_with(&suffix)
                        && target_host.as_bytes()[target_host.len() - suffix.len() - 1] == b'.'))
            {
                return Ok(true);
            }
            continue;
        }

        // Leading wildcard `*.example.com` (without inner wildcards): matches subdomains only.
        if let Some(suffix) = rule_host.strip_prefix("*.")
            && !suffix.contains('*')
            && !suffix.contains('?')
        {
            let suffix = normalize_host(suffix);
            if target_ip.is_none()
                && !suffix.is_empty()
                && target_host.len() > suffix.len()
                && target_host.ends_with(&suffix)
                && target_host.as_bytes()[target_host.len() - suffix.len() - 1] == b'.'
            {
                return Ok(true);
            }
            continue;
        }

        // General wildcard pattern (e.g. `192.168.*` or `dev-?.internal`).
        if rule_host.contains('*') || rule_host.contains('?') {
            let matched = if budget.is_some() {
                try_sh_exp_match_ascii_icase_with_budget(&target_host, &rule_host, &mut budget)?
            } else {
                sh_exp_match_ascii_icase(&target_host, &rule_host)
            };
            if matched {
                return Ok(true);
            }
            continue;
        }

        // Exact hostname or subdomain suffix per NO_PROXY convention: exact match or `.rule_host`.
        let clean_rule = normalize_host(&rule_host);
        if target_host == clean_rule
            || (target_ip.is_none()
                && target_host.len() > clean_rule.len()
                && target_host.ends_with(&clean_rule)
                && target_host.as_bytes()[target_host.len() - clean_rule.len() - 1] == b'.')
        {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Evaluates `raw_url` against an ordered list of [`ProxyRule`] entries, returning the first
/// matching decision or a `Direct` fallback when no rule matches.
pub fn evaluate_proxy_rules(raw_url: &str, rules: &[ProxyRule]) -> Result<ProxyDecision, NetCfgError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(NetCfgError::InvalidInput("URL must not be empty".to_owned()));
    }

    let parsed = if trimmed.contains("://") {
        Url::parse(trimmed)
            .map_err(|err| NetCfgError::InvalidInput(format!("invalid URL `{trimmed}`: {err}")))?
    } else {
        Url::parse(&format!("http://{trimmed}"))
            .map_err(|err| NetCfgError::InvalidInput(format!("invalid URL `{trimmed}`: {err}")))?
    };

    let host_raw = parsed
        .host_str()
        .ok_or_else(|| NetCfgError::InvalidInput(format!("URL `{trimmed}` has no host")))?;
    let host = normalize_host(host_raw);
    let scheme = parsed.scheme().to_ascii_lowercase();
    let port = parsed
        .port_or_known_default()
        .unwrap_or_else(|| default_port_for_scheme(&scheme));
    let host_ip = host.parse::<IpAddr>().ok();

    let mut remaining_steps = MAX_GLOB_WORK_STEPS;
    let mut budget = Some(&mut remaining_steps);
    consume_glob_steps(&mut budget, trimmed.len())?;

    for (idx, rule) in rules.iter().enumerate() {
        consume_glob_steps(&mut budget, rule.pattern.len().max(1))?;
        if matches_proxy_rule(rule, &host, host_ip, port, &scheme, &mut budget)? {
            return Ok(ProxyDecision {
                url: parsed.to_string(),
                host,
                port,
                scheme,
                action: rule.action,
                proxy: if rule.action == ProxyActionKind::Proxy {
                    rule.proxy.clone()
                } else {
                    None
                },
                matched_rule_index: u32::try_from(idx).ok(),
                matched_rule_name: rule.name.clone(),
                matched_pattern: Some(rule.pattern.clone()),
            });
        }
    }

    Ok(ProxyDecision {
        url: parsed.to_string(),
        host,
        port,
        scheme,
        action: ProxyActionKind::Direct,
        proxy: None,
        matched_rule_index: None,
        matched_rule_name: None,
        matched_pattern: None,
    })
}

fn matches_proxy_rule(
    rule: &ProxyRule,
    host: &str,
    host_ip: Option<IpAddr>,
    port: u16,
    scheme: &str,
    budget: &mut Option<&mut usize>,
) -> Result<bool, NetCfgError> {
    let pattern = rule.pattern.trim();
    let matched = match rule.kind {
        ProxyRuleKind::ExactDomain => !pattern.is_empty() && host == normalize_host(pattern),
        ProxyRuleKind::DomainSuffix => {
            let stripped = pattern
                .trim_start_matches("*.")
                .trim_start_matches('.')
                .trim_end_matches('.');
            let suffix = normalize_host(stripped);
            host_ip.is_none()
                && !suffix.is_empty()
                && (host == suffix
                    || (host.len() > suffix.len()
                        && host.ends_with(&suffix)
                        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'))
        },
        ProxyRuleKind::DomainKeyword => {
            let needle = pattern.to_ascii_lowercase();
            if needle.is_empty() {
                false
            } else {
                consume_glob_steps(budget, host.len().saturating_add(needle.len()))?;
                host.contains(&needle)
            }
        },
        ProxyRuleKind::HostGlob => {
            !pattern.is_empty() && try_sh_exp_match_ascii_icase_with_budget(host, pattern, budget)?
        },
        ProxyRuleKind::Cidr => host_ip.is_some_and(|ip| is_in_cidr(&ip.to_string(), pattern)),
        ProxyRuleKind::IpExact => {
            let Some(ip) = host_ip else {
                return Ok(false);
            };
            normalize_host(pattern)
                .parse::<IpAddr>()
                .is_ok_and(|target| target == ip)
        },
        ProxyRuleKind::Port => matches_port_spec(port, pattern),
        ProxyRuleKind::Scheme => !pattern.is_empty() && scheme.eq_ignore_ascii_case(pattern),
        ProxyRuleKind::All => true,
    };
    Ok(matched)
}

fn matches_port_spec(port: u16, spec: &str) -> bool {
    for token in spec.split(',') {
        let part = token.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start, end)) = part.split_once('-') {
            if let (Ok(s), Ok(e)) = (start.trim().parse::<u16>(), end.trim().parse::<u16>())
                && port >= s
                && port <= e
            {
                return true;
            }
        } else if let Ok(exact) = part.parse::<u16>()
            && port == exact
        {
            return true;
        }
    }
    false
}

fn default_port_for_scheme(scheme: &str) -> u16 {
    match scheme {
        "https" | "wss" => 443,
        "socks5" | "socks5h" | "socks4" => 1080,
        "ftp" => 21,
        _ => 80,
    }
}

fn is_local_target(host: &str, ip: Option<IpAddr>) -> bool {
    if host == "localhost" || host.ends_with(".localhost") || is_plain_host_name(host) {
        return true;
    }
    match ip {
        Some(IpAddr::V4(v4)) => v4.is_loopback() || v4 == Ipv4Addr::UNSPECIFIED,
        Some(IpAddr::V6(v6)) => v6.is_loopback() || v6 == Ipv6Addr::UNSPECIFIED,
        None => false,
    }
}

pub(crate) fn normalize_host(host: &str) -> String {
    let trimmed = host.trim();
    let stripped = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let no_dot = stripped.trim_end_matches('.');
    if !no_dot.is_ascii()
        && let Ok(url::Host::Domain(ascii_domain)) = url::Host::parse(no_dot)
    {
        return ascii_domain.trim_end_matches('.').to_ascii_lowercase();
    }
    no_dot.to_ascii_lowercase()
}

fn extract_host_and_port(input: &str) -> Option<(String, Option<u16>)> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        let parsed = Url::parse(trimmed).ok()?;
        let host = normalize_host(parsed.host_str()?);
        let port = parsed.port_or_known_default();
        return Some((host, port));
    }
    let (host, port) = split_rule_host_port(trimmed)?;
    if let Some((v6, zone)) = parse_scoped_ipv6_exact(host) {
        return Some((format!("{v6}%{zone}"), port));
    }
    let normalized = normalize_host(host);
    if normalized.is_empty() {
        None
    } else {
        Some((normalized, port))
    }
}

fn split_rule_host_port(entry: &str) -> Option<(&str, Option<u16>)> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Bracketed IPv6 with optional zone and optional `:port`: `[::1]:8080`, `[fe80::1%eth0]:443`, `[::1]`.
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (v6, after) = rest.split_once(']')?;
        parse_ipv6_with_optional_zone(v6)?;
        if after.is_empty() {
            return Some((v6, None));
        }
        let port_str = after.strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
        return Some((v6, Some(port)));
    }

    // Plain IPv6 literal without brackets has more than one `:`.
    if trimmed.matches(':').count() > 1 {
        return Some((trimmed, None));
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.is_empty() {
            return None;
        }
        let port = port_str.parse::<u16>().ok().filter(|&p| p > 0)?;
        return Some((host, Some(port)));
    }

    Some((trimmed, None))
}

/// Supports BSD/macOS abbreviated IPv4 CIDR bypass entries such as `169.254/16` or `10/8`.
fn is_in_abbreviated_ipv4_cidr(ip: IpAddr, cidr: &str) -> bool {
    let IpAddr::V4(addr) = ip else {
        return false;
    };
    let Some((net_part, prefix_part)) = cidr.trim().split_once('/') else {
        return false;
    };
    let Ok(prefix_len) = prefix_part.trim().parse::<u32>() else {
        return false;
    };
    if prefix_len > 32 {
        return false;
    }
    let parts: Vec<&str> = net_part.trim().split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return false;
    }
    let mut octets = [0u8; 4];
    for (i, part) in parts.iter().enumerate() {
        let Ok(octet) = part.parse::<u8>() else {
            return false;
        };
        octets[i] = octet;
    }
    let net = Ipv4Addr::from(octets);
    let mask = if prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix_len)
    };
    (u32::from(addr) & mask) == (u32::from(net) & mask)
}
