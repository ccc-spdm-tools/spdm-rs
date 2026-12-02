// Copyright (c) 2026 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

use crate::common::device_io::{TestSpdmDeviceIo, TestTransportEncap};
use crate::common::util::create_info;
use async_trait::async_trait;
use spdmlib::common::{SpdmChunkStatus, SpdmDeviceIo};
use spdmlib::error::SpdmResult;
use spdmlib::protocol::*;
use spdmlib::requester::RequesterContext;
use spin::Mutex;
extern crate alloc;
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::future::Future;
use core::task::{Context, Waker};

/// Frame one transport message for `TestSpdmDeviceIo` + `TestTransportEncap`:
/// `[u32 LE length][secure flag][spdm bytes]`.
fn framed(spdm: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(((spdm.len() + 1) as u32).to_le_bytes());
    out.push(0u8);
    out.extend_from_slice(spdm);
    out
}

/// SPDM 1.2 requester whose responder advertises CHUNK_CAP and the smallest
/// DataTransferSize (42), forcing any ordinary request to be chunked.
fn chunking_requester(device_io: Arc<Mutex<dyn SpdmDeviceIo + Send + Sync>>) -> RequesterContext {
    let (config_info, provision_info) = create_info();
    let mut requester = RequesterContext::new(
        device_io,
        Arc::new(Mutex::new(TestTransportEncap)),
        config_info,
        provision_info,
    );
    requester.common.reset_runtime_info();
    requester.common.negotiate_info.spdm_version_sel = SpdmVersion::SpdmVersion12;
    requester.common.negotiate_info.req_capabilities_sel = SpdmRequestCapabilityFlags::CHUNK_CAP;
    requester.common.negotiate_info.rsp_capabilities_sel = SpdmResponseCapabilityFlags::CHUNK_CAP;
    requester.common.negotiate_info.rsp_data_transfer_size_sel = 42;
    requester.common.negotiate_info.rsp_max_spdm_msg_size_sel = 0;
    requester
}

/// Drive the requester into `send_large_request` and feed it a CHUNK_SEND_ACK
/// with EARLY_ERROR_DETECTED whose attached "response to large request" is
/// `trailer`. Returns the result of `send_message`.
fn chunk_send_with_early_error_trailer(trailer: &[u8]) -> spdmlib::error::SpdmResult {
    let mut ack = vec![
        0x12, // SPDM 1.2
        0x05, // CHUNK_SEND_ACK
        0x01, // Param1: EARLY_ERROR_DETECTED
        0x01, // Param2: handle (first chunk_req_handle after overflowing_add from 0)
        0x00, 0x00, // ChunkSeqNo = 0
    ];
    ack.extend_from_slice(trailer);

    let rx = Arc::new(Mutex::new(VecDeque::from(framed(&ack))));
    let tx = Arc::new(Mutex::new(VecDeque::<u8>::new()));

    let future = async {
        let mut requester = chunking_requester(Arc::new(Mutex::new(TestSpdmDeviceIo::new(rx, tx))));
        let request = [0x12u8; 100];
        requester.send_message(None, &request, false).await
    };
    executor::block_on(future)
}

/// A device may set EARLY_ERROR_DETECTED and attach a 2-byte trailer that
/// parses as an SPDM ERROR header with no error payload. This used to hit an
/// `unwrap()` on the missing payload and panic the requester; in `no_std`
/// firmware that halts the TPA for every tenant.
#[test]
fn test_chunk_send_ack_early_error_truncated_payload_is_rejected() {
    // Header only: version + ERROR code, zero payload bytes.
    assert!(chunk_send_with_early_error_trailer(&[0x12, 0x7F]).is_err());
    // Header + one payload byte (needs two).
    assert!(chunk_send_with_early_error_trailer(&[0x12, 0x7F, 0x01]).is_err());
}

/// A complete ERROR trailer that is not LargeResponse is accepted as an early
/// error and stops chunking without failing the send.
#[test]
fn test_chunk_send_ack_early_error_complete_payload_is_accepted() {
    // ERROR(Busy=0x03, 0x00).
    assert!(chunk_send_with_early_error_trailer(&[0x12, 0x7F, 0x03, 0x00]).is_ok());
}

/// With DataTransferSize 42, a 100-byte request goes out as four CHUNK_SENDs
/// of 26, 30, 30 and 14 bytes.
const LARGE_REQUEST_SIZE: u8 = 100;
const LARGE_REQUEST_CHUNKS: u16 = 4;
/// Response to the large request, attached to the last CHUNK_SEND_ACK.
const LARGE_REQUEST_RESPONSE: [u8; 6] = [0x12, 0x64, 0x00, 0x00, 0xA5, 0x5A];

/// SPDM 1.2 KEY_EXCHANGE header followed by filler bytes.
fn large_request() -> Vec<u8> {
    let mut request: Vec<u8> = (0..LARGE_REQUEST_SIZE).collect();
    request[..2].copy_from_slice(&[0x12, 0xE4]);
    request
}

/// CHUNK_SEND_ACKs for `seqs` of the first large request (handle 1), with the
/// response attached to the ACK of the last chunk.
fn chunk_send_acks(seqs: core::ops::Range<u16>) -> VecDeque<u8> {
    let mut acks = VecDeque::new();
    for seq in seqs {
        let mut ack = vec![0x12, 0x05, 0x00, 0x01];
        ack.extend(seq.to_le_bytes());
        if seq == LARGE_REQUEST_CHUNKS - 1 {
            ack.extend_from_slice(&LARGE_REQUEST_RESPONSE);
        }
        acks.extend(framed(&ack));
    }
    acks
}

/// SPDM messages recorded by `TestSpdmDeviceIo` in `tx`.
fn sent_messages(tx: &Mutex<VecDeque<u8>>) -> Vec<Vec<u8>> {
    let bytes: Vec<u8> = tx.lock().iter().copied().collect();
    let mut rest = &bytes[..];
    let mut messages = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        // Skip the length and the transport's secure flag.
        messages.push(rest[5..4 + len].to_vec());
        rest = &rest[4 + len..];
    }
    messages
}

/// SPDM 1.2 CHUNK_SENDs recorded in `tx` as (ChunkSeqNo, LAST_CHUNK, chunk).
fn sent_chunks(tx: &Mutex<VecDeque<u8>>) -> Vec<(u16, bool, Vec<u8>)> {
    sent_messages(tx)
        .into_iter()
        .map(|spdm| {
            assert_eq!(spdm[1], 0x85, "expected CHUNK_SEND, got {:02x?}", spdm);
            assert_eq!(spdm[3], 0x01, "unexpected large request handle");
            let seq = u16::from_le_bytes([spdm[4], spdm[5]]);
            let chunk_offset = if seq == 0 { 16 } else { 12 };
            (seq, spdm[2] & 0x01 != 0, spdm[chunk_offset..].to_vec())
        })
        .collect()
}

/// Records sends like `TestSpdmDeviceIo`, but the send after
/// `sends_before_checkpoint` never completes. This stands in for a requester
/// that saves a checkpoint and yields while a message is in flight, then
/// resumes from that checkpoint, in a new context, once the response arrives.
struct CheckpointingDeviceIo {
    inner: TestSpdmDeviceIo,
    sends_before_checkpoint: usize,
}

#[async_trait]
impl SpdmDeviceIo for CheckpointingDeviceIo {
    async fn receive(
        &mut self,
        out_buffer: Arc<Mutex<&mut [u8]>>,
        timeout: usize,
    ) -> Result<usize, usize> {
        self.inner.receive(out_buffer, timeout).await
    }

    async fn send(&mut self, buffer: Arc<&[u8]>) -> SpdmResult {
        self.inner.send(buffer).await?;
        if self.sends_before_checkpoint == 0 {
            core::future::pending::<()>().await;
        }
        self.sends_before_checkpoint -= 1;
        Ok(())
    }

    async fn flush_all(&mut self) -> SpdmResult {
        Ok(())
    }
}

/// Send the large request until CHUNK_SEND `seq` is in flight, and return the
/// checkpoint exported at that point together with what was sent so far.
/// `unmarked` drops the pending-ACK mark, as checkpoints exported before it
/// existed lack it.
fn checkpoint_during_chunk_send(seq: u16, unmarked: bool) -> (Vec<u8>, Arc<Mutex<VecDeque<u8>>>) {
    let rx = Arc::new(Mutex::new(chunk_send_acks(0..seq)));
    let tx = Arc::new(Mutex::new(VecDeque::new()));
    let mut requester = chunking_requester(Arc::new(Mutex::new(CheckpointingDeviceIo {
        inner: TestSpdmDeviceIo::new(rx, tx.clone()),
        sends_before_checkpoint: seq as usize,
    })));
    let request = large_request();
    {
        let mut send = Box::pin(requester.send_message(None, &request, false));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(send.as_mut().poll(&mut cx).is_pending());
    }
    if unmarked {
        requester.common.chunk_context.response_pending = false;
    }
    let checkpoint = requester.common.export().expect("export failed");
    (checkpoint, tx)
}

/// What a requester restored by `resume_from_checkpoint` did.
struct Resumed {
    response: SpdmResult<Vec<u8>>,
    chunk_state_idle: bool,
    sent: Arc<Mutex<VecDeque<u8>>>,
    unread_bytes: usize,
}

/// Restore `checkpoint` into a new requester that receives `rx`. It sends
/// `new_request` if given, then receives a response on `session_id`.
fn resume_from_checkpoint(
    checkpoint: Vec<u8>,
    rx: VecDeque<u8>,
    new_request: Option<&'static [u8]>,
    session_id: Option<u32>,
) -> Resumed {
    let rx = Arc::new(Mutex::new(rx));
    let tx = Arc::new(Mutex::new(VecDeque::new()));
    let device_io = TestSpdmDeviceIo::new(rx.clone(), tx.clone());
    let (response, chunk_state_idle) = executor::block_on(async move {
        let mut requester = chunking_requester(Arc::new(Mutex::new(device_io)));
        requester.common.import(&checkpoint).expect("import failed");
        let mut result = Ok(());
        if let Some(request) = new_request {
            result = requester.send_message(None, request, false).await;
        }
        let mut response = vec![0u8; spdmlib::config::MAX_SPDM_MSG_SIZE];
        let result = match result {
            Ok(()) => requester
                .receive_message(session_id, &mut response, false)
                .await
                .map(|used| response[..used].to_vec()),
            Err(e) => Err(e),
        };
        let idle = requester.common.chunk_context.chunk_status == SpdmChunkStatus::Idle;
        (result, idle)
    });
    let unread_bytes = rx.lock().len();
    Resumed {
        response,
        chunk_state_idle,
        sent: tx,
        unread_bytes,
    }
}

/// The requester may checkpoint while any CHUNK_SEND of a large request is in
/// flight (some integrations do so before every send). The restored requester
/// must consume that chunk's CHUNK_SEND_ACK, send only the remaining chunks
/// and return the response attached to the last ACK. It used to return the
/// partially sent request as the response instead. Checkpoints without the
/// pending-ACK mark, from before it existed, must resume the same way.
#[test]
fn test_chunk_send_resumes_from_checkpoint_at_every_chunk() {
    for (seq, unmarked) in (0..LARGE_REQUEST_CHUNKS).flat_map(|seq| [(seq, false), (seq, true)]) {
        let (checkpoint, sent_before) = checkpoint_during_chunk_send(seq, unmarked);
        let resumed = resume_from_checkpoint(
            checkpoint,
            chunk_send_acks(seq..LARGE_REQUEST_CHUNKS),
            None,
            None,
        );

        assert_eq!(
            resumed.response.expect("resumed receive failed"),
            LARGE_REQUEST_RESPONSE,
            "checkpoint at chunk {} (unmarked: {})",
            seq,
            unmarked
        );
        assert!(
            resumed.chunk_state_idle,
            "chunk state left active after chunk {}",
            seq
        );
        assert_eq!(
            resumed.unread_bytes, 0,
            "CHUNK_SEND_ACKs left unread after chunk {}",
            seq
        );

        // Every chunk went out exactly once, in order, either before the
        // checkpoint or after the restore, and together they carry the request.
        let chunks: Vec<_> = sent_chunks(&sent_before)
            .into_iter()
            .chain(sent_chunks(&resumed.sent))
            .collect();
        assert_eq!(sent_chunks(&sent_before).len(), seq as usize + 1);
        assert_eq!(chunks.len(), LARGE_REQUEST_CHUNKS as usize);
        for (index, (chunk_seq, last, _)) in chunks.iter().enumerate() {
            assert_eq!(*chunk_seq as usize, index);
            assert_eq!(*last, index == LARGE_REQUEST_CHUNKS as usize - 1);
        }
        let payload: Vec<u8> = chunks.into_iter().flat_map(|chunk| chunk.2).collect();
        assert_eq!(payload, large_request());
    }
}

/// A CHUNK_SEND restored from a checkpoint is only resumed on the session it
/// was sent on.
#[test]
fn test_chunk_send_resume_rejects_other_session() {
    let (checkpoint, _) = checkpoint_during_chunk_send(1, false);
    let resumed = resume_from_checkpoint(
        checkpoint,
        chunk_send_acks(1..LARGE_REQUEST_CHUNKS),
        None,
        Some(0xFFFF_FFFE),
    );

    assert!(resumed.response.is_err());
    assert!(resumed.chunk_state_idle);
    assert!(sent_messages(&resumed.sent).is_empty());
}

/// A new request abandons a CHUNK_SEND still pending in a restored checkpoint:
/// the requester sends the new request and returns its response, without
/// resuming the old transfer.
#[test]
fn test_new_request_discards_pending_chunk_send() {
    const SMALL_REQUEST: [u8; 4] = [0x12, 0xE8, 0x00, 0x00];
    let (checkpoint, _) = checkpoint_during_chunk_send(1, false);
    let resumed = resume_from_checkpoint(
        checkpoint,
        VecDeque::from(framed(&LARGE_REQUEST_RESPONSE)),
        Some(&SMALL_REQUEST),
        None,
    );

    assert_eq!(
        resumed.response.expect("new request failed"),
        LARGE_REQUEST_RESPONSE
    );
    assert!(resumed.chunk_state_idle);
    assert_eq!(resumed.unread_bytes, 0);
    assert_eq!(sent_messages(&resumed.sent), vec![SMALL_REQUEST.to_vec()]);
}
