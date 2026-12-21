//! Decoder regression tests against synthetic captures (a generated ffmpeg
//! test pattern, encrypted exactly as an Apple TV frames it). The reference
//! outputs came from the original, hardware-verified Python decoder.

use std::path::PathBuf;

use polyverso::{audio_decode, capture, mirror_decode};

fn fixture(codec: &str, name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(codec).join(name)
}

fn check_video(codec: &str) {
    let s = capture::read_secrets(&fixture(codec, "atv_secrets.json")).unwrap();
    let data = std::fs::read(fixture(codec, "mirror_stream.bin")).unwrap();
    let (out, st, _) = mirror_decode::decode_stream(&data, &s.shared_key, s.video_scid.unwrap());
    assert_eq!(st.video_ok, 60);
    assert_eq!(st.video_bad, 0);
    assert_eq!(st.codec, codec);
    assert_eq!(st.fps, 30.0);
    assert_eq!(out, std::fs::read(fixture(codec, "ref.h264")).unwrap());

    // The live decoder must give the same bytes when fed in odd-sized chunks.
    let tmp = std::env::temp_dir().join(format!("polyverso-live-{codec}-{}.es", std::process::id()));
    let mut live = mirror_decode::LiveMirrorDecoder::new(
        &s.shared_key,
        s.video_scid.unwrap(),
        &tmp,
        None,
        Box::new(|_| {}),
    )
    .unwrap();
    for chunk in data.chunks(1777) {
        live.feed(chunk);
    }
    live.close();
    assert_eq!(std::fs::read(&tmp).unwrap(), out);
    let _ = std::fs::remove_file(tmp);
}

#[test]
fn h264_capture_decodes_byte_exact() {
    check_video("h264");
}

#[test]
fn hevc_capture_decodes_byte_exact() {
    check_video("hevc");
}

#[test]
fn audio_capture_decrypts_and_wraps() {
    for codec in ["h264", "hevc"] {
        let s = capture::read_secrets(&fixture(codec, "atv_secrets.json")).unwrap();
        let raw = std::fs::read(fixture(codec, "audio_stream.bin")).unwrap();
        let (aus, st) = audio_decode::decode_audio_stream(&raw, &s.shared_key, s.audio_scid.unwrap());
        assert_eq!((st.ok, st.bad), (50, 0));
        let tmp = std::env::temp_dir().join(format!("polyverso-audio-{codec}-{}.m4a", std::process::id()));
        audio_decode::build_eld_m4a(&aus, &tmp, s.audio_sr, 2, s.audio_spf).unwrap();
        assert_eq!(std::fs::read(&tmp).unwrap(), std::fs::read(fixture(codec, "ref_audio.m4a")).unwrap());
        let _ = std::fs::remove_file(tmp);
    }
}
