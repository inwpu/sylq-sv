// Test for T-02: concurrent assertion skip visibility
//
// Contains two assertions:
//   1. An immediate assertion (VERIFIABLE) — always holds (tautology on 1-bit signal)
//   2. A concurrent assertion with ##1 delay (SKIPPED) — T-11 only handles delay=0
//      overlapping implications; delay>0 requires multi-cycle unrolling (use --cycles 2)
//
// Expected result (--sv 1):
//   Assertions found: 2
//   Assertions verified: 1  |  SKIPPED: 1
//   SKIPPED [concurrent] ... reason: delay=1 requires ...
//   Result: No violation in 1 verified assertion(s), but 1 assertion(s) were SKIPPED
//
// Note: the original version used plain `req |-> ack` which T-11 now evaluates
// fully (finding a violation when req=1, ack=0). Updated to use ##1 delay so
// the assertion remains SKIPPED and this design still tests T-02 skip reporting.

`default_nettype none

module concurrent_assert_skipped (
    input  logic clk,
    input  logic req,
    input  logic ack
);
    // Immediate assertion: req is 1-bit — tautology, always verified, never violated.
    always @(posedge clk) begin
        assert (req == 1'b0 || req == 1'b1);
    end

    // Concurrent assertion with ##1 delay: T-11 skips delay>0 (needs --cycles 2).
    // After T-02 fix this must appear in the summary as SKIPPED, not silently ignored.
    assert property (@(posedge clk) req |-> ##1 ack);

endmodule
