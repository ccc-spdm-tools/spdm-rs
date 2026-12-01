// Copyright (c) 2022 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 or MIT

use spdmlib::time::SpdmTime;
// Fuzzed RDT values would otherwise stall the fuzzer for up to 2^31 us.
pub static SPDM_TIME_IMPL: SpdmTime = SpdmTime {
    sleep_cb: |_: usize| {},
};
