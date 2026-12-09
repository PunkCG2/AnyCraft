//! Windows security catalog files (`.cat`): a PKCS#7 `SignedData` whose content is a certificate
//! trust list of type 1.3.6.1.4.1.311.10.1, listing the hashes of the files it vouches for.
//! Read from the public ASN.1/CMS structure; no signature is checked here.

use crate::der::{self, Tlv};
use serde::Serialize;

const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const CATALOG_LIST: &str = "1.3.6.1.4.1.311.10.1";

/// What the catalog's envelope says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogInfo {
    /// The encapsulated content type (always the catalog list OID here).
    pub content_type: &'static str,
    /// Certificates carried in the signature block.
    pub certificates: usize,
    /// Subject of the first certificate, when readable.
    pub first_certificate_subject: Option<String>,
    /// Entries in the list (one per vouched-for file or package), when the list reads cleanly.
    pub entries: Option<usize>,
}

fn oid_of(data: &[u8], t: &Tlv) -> Option<String> {
    if t.tag != 0x06 {
        return None;
    }
    Some(der::oid(t.bytes(data)?)).filter(|o| o != "invalid")
}

/// Read a catalog. `None` unless the bytes are DER `SignedData` carrying the catalog list type.
pub fn catalog_info(data: &[u8]) -> Option<CatalogInfo> {
    // A DER SEQUENCE with a long-form length, which every real catalog has.
    if data.first() != Some(&0x30) || data.get(1).is_none_or(|b| *b < 0x80) {
        return None;
    }
    let outer = der::read(data, 0)?;
    if outer.end() > data.len() {
        return None;
    }
    let top = der::children(data, &outer);
    if oid_of(data, top.first()?)? != SIGNED_DATA {
        return None;
    }
    let wrapper = top.get(1).filter(|t| t.tag == 0xa0)?;
    let signed = der::children(data, wrapper).into_iter().next().filter(|t| t.tag == 0x30)?;
    let fields = der::children(data, &signed);
    // version, digestAlgorithms, encapContentInfo, then optional certificates and signer infos.
    let encap = fields.get(2).filter(|t| t.tag == 0x30)?;
    let encap_kids = der::children(data, encap);
    if oid_of(data, encap_kids.first()?)? != CATALOG_LIST {
        return None;
    }
    let certs: Vec<&[u8]> = der::pkcs7_certificates(data);
    let first_certificate_subject = certs.first().and_then(|c| der::certificate(c)).map(|c| c.subject).filter(|s| !s.is_empty());
    let entries = encap_kids
        .get(1)
        .filter(|t| t.tag == 0xa0)
        .and_then(|t| der::children(data, t).into_iter().next())
        .filter(|t| t.tag == 0x30)
        .and_then(|list| {
            // The list's entries are the one child SEQUENCE whose own children are SEQUENCEs
            // (the algorithm identifier's first child is an OID, a usage's too).
            der::children(data, &list).into_iter().find(|c| c.tag == 0x30 && der::children(data, c).first().is_some_and(|k| k.tag == 0x30))
        })
        .map(|entries| der::children(data, &entries).len());
    Some(CatalogInfo { content_type: CATALOG_LIST, certificates: certs.len(), first_certificate_subject, entries })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DER length bytes, long form so the structure looks like a real catalog.
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag, 0x82, (body.len() >> 8) as u8, body.len() as u8];
        v.extend_from_slice(body);
        v
    }

    fn oid(content: &[u8]) -> Vec<u8> {
        let mut v = vec![0x06, content.len() as u8];
        v.extend_from_slice(content);
        v
    }

    /// SignedData wrapping `content_oid`, with a list of `n` empty entries.
    fn signed(content_oid: &[u8], n: usize) -> Vec<u8> {
        let entry = tlv(0x30, &tlv(0x30, &[]));
        let entries = tlv(0x30, &entry.repeat(n));
        let list = tlv(0x30, &[tlv(0x30, &oid(&[0x2b, 6])), entries].concat());
        let encap = tlv(0x30, &[oid(content_oid), tlv(0xa0, &list)].concat());
        let sd = tlv(0x30, &[vec![2, 1, 1], tlv(0x31, &[]), encap, tlv(0x31, &[])].concat());
        tlv(0x30, &[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2]), tlv(0xa0, &sd)].concat())
    }

    const CATALOG_OID: [u8; 8] = [0x2b, 6, 1, 4, 1, 0x82, 0x37, 10];

    #[test]
    fn recognises_a_catalog_and_counts_entries() {
        let mut oid_bytes = CATALOG_OID.to_vec();
        oid_bytes.push(1);
        let info = catalog_info(&signed(&oid_bytes, 3)).unwrap();
        assert_eq!(info.content_type, CATALOG_LIST);
        assert_eq!(info.entries, Some(3));
    }

    #[test]
    fn other_signed_data_is_not_a_catalog() {
        // The same envelope around plain data (1.2.840.113549.1.7.1) is some other CMS file.
        let plain = signed(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1], 1);
        assert!(catalog_info(&plain).is_none());
        assert!(catalog_info(b"").is_none());
        assert!(catalog_info(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_none());
        for cut in 0..40 {
            let mut oid_bytes = CATALOG_OID.to_vec();
            oid_bytes.push(1);
            let whole = signed(&oid_bytes, 2);
            let _ = catalog_info(&whole[..cut.min(whole.len())]);
        }
    }
}
