// sf-smarthardwareguard — Rust port conformance check (embedded SHA-256/HMAC, no external crates).
use std::collections::HashMap;
use std::env;
use std::fs;

const K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];

fn sha256(msg: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let mut data = msg.to_vec();
    let bitlen = (msg.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 { data.push(0); }
    data.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in data.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = ((chunk[i*4] as u32) << 24) | ((chunk[i*4+1] as u32) << 16)
                 | ((chunk[i*4+2] as u32) << 8) | (chunk[i*4+3] as u32);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a,mut b,mut c,mut d,mut e,mut f,mut g,mut hh) =
            (h[0],h[1],h[2],h[3],h[4],h[5],h[6],h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh=g; g=f; f=e; e=d.wrapping_add(t1); d=c; c=b; b=a; a=t1.wrapping_add(t2);
        }
        h[0]=h[0].wrapping_add(a); h[1]=h[1].wrapping_add(b); h[2]=h[2].wrapping_add(c); h[3]=h[3].wrapping_add(d);
        h[4]=h[4].wrapping_add(e); h[5]=h[5].wrapping_add(f); h[6]=h[6].wrapping_add(g); h[7]=h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for i in 0..8 { out[i*4..i*4+4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
fn sha_hex(m: &str) -> String { hex(&sha256(m.as_bytes())) }

fn hmac_hex(key: &str, msg: &str) -> String {
    let mut k0 = [0u8; 64];
    let kb = key.as_bytes();
    if kb.len() > 64 { k0[..32].copy_from_slice(&sha256(kb)); }
    else { k0[..kb.len()].copy_from_slice(kb); }
    let mut ipad = [0u8; 64]; let mut opad = [0u8; 64];
    for i in 0..64 { ipad[i] = k0[i] ^ 0x36; opad[i] = k0[i] ^ 0x5c; }
    let mut inner = ipad.to_vec(); inner.extend_from_slice(msg.as_bytes());
    let ih = sha256(&inner);
    let mut outer = opad.to_vec(); outer.extend_from_slice(&ih);
    hex(&sha256(&outer))
}

fn commit(m: &str, p: &str, s: &str) -> String {
    sha_hex(&format!("{}|{}|{}", m, p, s))[..32].to_string()
}
fn csv(s: &str) -> Vec<&str> { if s.is_empty() { vec![] } else { s.split(',').collect() } }

struct Ref { backend: String, allowed: Vec<String>, impl_: Vec<String>, aks: HashMap<String,String> }

fn verify_reason(b:&str,pr:&str,n:&str,me:&str,ak:&str,sig:&str,iss:&[&str],con:&[&str],r:&Ref)->&'static str {
    if b != r.backend { return "backend_mismatch"; }
    if !iss.contains(&n) { return "nonce_unknown"; }
    if con.contains(&n) { return "nonce_replayed"; }
    if !r.impl_.iter().any(|x| x==b) { return "backend_unavailable"; }
    match r.aks.get(ak) {
        Some(key) if hmac_hex(key, &format!("{}|{}|{}|{}", b, pr, n, me)) == sig => {}
        _ => return "ak_signature_invalid",
    }
    if !r.allowed.iter().any(|x| x==me) { return "measurement_not_known_good"; }
    "attested"
}

fn main() {
    let path = env::args().nth(1).unwrap_or("../conformance/vectors.tsv".into());
    let text = fs::read_to_string(&path).expect("read vectors");
    let mut r = Ref { backend: String::new(), allowed: vec![], impl_: vec![], aks: HashMap::new() };
    let (mut fail, mut total) = (0, 0);
    for line in text.lines() {
        if line.is_empty() { continue; }
        let f: Vec<&str> = line.split('\t').collect();
        let g = |i: usize| -> &str { f.get(i).copied().unwrap_or("") };
        total += 1;
        match f[0] {
            "REF" => {
                r.backend = g(1).to_string();
                r.allowed = csv(g(2)).iter().map(|s| s.to_string()).collect();
                r.impl_ = csv(g(4)).iter().map(|s| s.to_string()).collect();
                r.aks.clear();
                for kv in csv(g(3)) { if let Some(p) = kv.find(':') { r.aks.insert(kv[..p].to_string(), kv[p+1..].to_string()); } }
            }
            "SHA" => if sha_hex(g(1)) != g(2) { fail += 1; println!("FAIL SHA {}", g(1)); },
            "HMAC" => if hmac_hex(g(1), g(2)) != g(3) { fail += 1; println!("FAIL HMAC"); },
            "COMMIT" => if commit(g(1), g(2), g(3)) != g(4) { fail += 1; println!("FAIL COMMIT"); },
            "VERIFY" => {
                let reason = verify_reason(g(1),g(2),g(3),g(4),g(5),g(6),&csv(g(7)),&csv(g(8)),&r);
                let c = commit(g(4), g(2), g(9));
                if reason != g(10) || c != g(11) { fail += 1; println!("FAIL VERIFY {}: {} vs {}", g(3), reason, g(10)); }
            }
            _ => {}
        }
    }
    println!("{}", if fail == 0 { format!("rust: CONFORMANT ({} vectors)", total) } else { format!("rust: {} FAIL", fail) });
    std::process::exit(if fail > 0 { 1 } else { 0 });
}
