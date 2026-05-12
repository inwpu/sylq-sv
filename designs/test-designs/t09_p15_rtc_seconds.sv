// T-09 Benchmark: Hack@DAC 2018 — Property p15
// Module: rtc_clock (simplified)
// Bug: CWE-1247 — Faulty RTC logic allows r_seconds to reach 8'h59 (BCD 59)
// Property: assert (r_seconds < 8'h59)   [from properties.tcl HACKDAC_p15]
//
// Expected SylQ-SV result: VIOLATION FOUND
//   Initial r_seconds=8'h58, tick=1 → BCD increment → new r_seconds=8'h59
//   Implies(tick, r_seconds < 8'h59) violated.
//
// From hackatdac18-2018-soc/rtl/pulpissimo/rtc_clock.sv
// The BCD increment has a bug: when r_seconds == 8'h58, lower nibble 8 → 9,
// but 0x58 < 0x59, so the upper nibble guard doesn't reset it → r_seconds = 8'h59.

`default_nettype none

module t09_p15_rtc_seconds (
    input  logic       clk,
    input  logic       rstn,
    input  logic       tick       // advance seconds counter
);
    logic [7:0] r_seconds;

    always_ff @(posedge clk or negedge rstn) begin
        if (!rstn) begin
            r_seconds <= 8'h00;
        end else if (tick) begin
            // BCD increment — same logic as rtc_clock.sv lines 192-199
            if (r_seconds[3:0] >= 4'h9)
                r_seconds[3:0] <= 4'h0;
            else
                r_seconds[3:0] <= r_seconds[3:0] + 4'h1;
            if (r_seconds >= 8'h59)
                r_seconds[7:4] <= 4'h0;
            else if (r_seconds[3:0] >= 4'h9)
                r_seconds[7:4] <= r_seconds[7:4] + 4'h1;
        end
    end

    // HACKDAC_p15: seconds register must never reach BCD 59 (8'h59).
    // Uses |-> so T-11 evaluates it against the post-cycle symbolic state.
    assert property (@(posedge clk) tick |-> (r_seconds < 8'h59));

endmodule
