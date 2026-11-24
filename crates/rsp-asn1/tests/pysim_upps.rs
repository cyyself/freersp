//! Parse the sample UPPs shipped with pySim (set PYSIM_DIR); skipped otherwise.

#[test]
fn pysim_sample_upp_headers() {
    let Ok(dir) = std::env::var("PYSIM_DIR") else {
        eprintln!("PYSIM_DIR not set, skipping");
        return;
    };
    let upp = std::fs::read(format!("{dir}/smdpp-data/upp/TS48V1-A-UNIQUE.der")).unwrap();
    let h = rsp_asn1::saip::parse_header(&upp).unwrap();
    assert_eq!(h.iccid, "8949449999999990023");
    let pes = rsp_asn1::saip::split_pes(&upp).unwrap();
    assert!(pes.len() > 10);
    assert_eq!(pes.iter().map(|p| p.raw.len()).sum::<usize>(), upp.len());
    let mut n = 0;
    for e in std::fs::read_dir(format!("{dir}/smdpp-data/upp")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().map(|x| x == "der").unwrap_or(false) {
            let h = rsp_asn1::saip::parse_header(&std::fs::read(&p).unwrap()).unwrap();
            assert!(rsp_asn1::bcd::is_valid_iccid(&h.iccid), "{}: {}", p.display(), h.iccid);
            n += 1;
        }
    }
    assert!(n > 5);
}

#[test]
fn pysim_sample_upp_summaries() {
    let Ok(dir) = std::env::var("PYSIM_DIR") else {
        eprintln!("PYSIM_DIR not set, skipping");
        return;
    };
    let mut n = 0;
    for e in std::fs::read_dir(format!("{dir}/smdpp-data/upp")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().map(|x| x == "der").unwrap_or(false) {
            let s = rsp_asn1::saip::summarize(&std::fs::read(&p).unwrap()).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            eprintln!("{}: imsis {:?} apps {} gfm-imsi {} end {}", p.file_name().unwrap().to_string_lossy(), s.imsis, s.has_applications, s.gfm_touches_imsi, s.has_end);
            assert!(s.has_end && s.well_formed && !s.gfm_touches_imsi && !s.imsi_unclear && !s.imsi_aliased, "{}: {s:?}", p.display());
            assert!(s.unknown_pes.is_empty(), "{}: unknown PEs {:x?}", p.display(), s.unknown_pes);
            n += 1;
        }
    }
    assert!(n > 5);
    let s = rsp_asn1::saip::summarize(&std::fs::read(format!("{dir}/smdpp-data/upp/TS48V5-SAIP2-1A-NOBERTLV-UNIQUE.der")).unwrap()).unwrap();
    assert_eq!(s.imsis, vec!["001010123456063".to_string()]);
    assert_eq!(s.cdma_imsis.len(), 2);
    assert!(s.cdma_imsis.iter().all(|i| i.starts_with("001")), "{:?}", s.cdma_imsis);
}

/// Every TS.48 sample profile can be a base: a subscriber written into it
/// reads back as written, and the result passes the platform's checks.
#[test]
fn pysim_samples_as_bases() {
    use rsp_asn1::build::{self, Carrier, Subscriber};
    let Ok(dir) = std::env::var("PYSIM_DIR") else {
        eprintln!("PYSIM_DIR not set, skipping");
        return;
    };
    let mut n = 0;
    for e in std::fs::read_dir(format!("{dir}/smdpp-data/upp")).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if !name.starts_with("TS48") || !name.ends_with(".der") {
            continue;
        }
        let base = std::fs::read(&p).unwrap();
        let info = build::inspect(&base).unwrap_or_else(|e| panic!("{name}: {e}"));
        let sub = Subscriber {
            iccid: "8949449999999990031".into(),
            imsi: "001010000000031".into(),
            ki: zeroize::Zeroizing::new([0x42; 16]),
            opc: zeroize::Zeroizing::new([0x24; 16]),
            msisdn: Some("15550000031".into()),
            pin1: build::encode_pin("4321"),
            adm1: build::encode_adm("87654321"),
            ..Default::default()
        };
        let carrier = Carrier { spn: Some("Lab".into()), normal_mode: true, pcscf: if info.has_pcscf_file { vec!["10.1.2.3".into()] } else { vec![] }, ..Default::default() };
        let u = build::build(&base, &carrier, &sub).unwrap_or_else(|e| panic!("{name}: {e}"));
        let s = rsp_asn1::saip::summarize(&u).unwrap();
        assert!(s.well_formed && s.has_end && !s.imsi_unclear && !s.imsi_aliased && !s.gfm_touches_imsi, "{name}: {s:?}");
        assert_eq!(s.imsis, ["001010000000031"], "{name}");
        // the base's CSIM (its CDMA identity and keys) is left out, with its RFM
        // element and EF.DIR record
        assert!(s.cdma_imsis.is_empty() && !s.pe_tags.iter().any(|t| matches!(*t, 0xB9 | 0xBA | 0xA5)), "{name}");
        let rfm = |u: &[u8]| rsp_asn1::saip::split_pes(u).unwrap().iter().filter(|p| p.tag == 0xA7).count();
        assert_eq!(rfm(&u) + 1, rfm(&base), "{name}");
        let csim_aid = hex::decode("a0000003431002f310ffff89020000ff").unwrap();
        if let Ok(out) = std::env::var("BUILD_DUMP_DIR") {
            std::fs::write(format!("{out}/{name}"), &u[..]).unwrap();
        }
        assert!(!u.windows(csim_aid.len()).any(|w| w == csim_aid.as_slice()), "{name}: CSIM AID left");
        for (alg, k, opc) in build::aka_values(&u).unwrap() {
            assert_eq!((alg, k, opc), (1, vec![0x42; 16], vec![0x24; 16]), "{name}");
        }
        eprintln!("{name}: {info:?} -> {} bytes", u.len());
        // for checking with other tools (BUILD_DUMP_DIR: an empty directory)
        if let Ok(out) = std::env::var("BUILD_DUMP_DIR") {
            std::fs::write(format!("{out}/{name}"), &u[..]).unwrap();
        }
        n += 1;
    }
    assert!(n > 10);
}
