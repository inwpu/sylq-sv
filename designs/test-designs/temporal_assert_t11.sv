// Test for T-11: temporal SVA |-> overlapping implication support.
//
// Expected results:
//   temporal_assert_violation.sv: req |-> ack VIOLATED
//     (req is driven 1, ack stays 0 → counterexample found)
//
//   temporal_assert_holds.sv:  req |-> ack HOLDS
//     (ack is always assigned = req → implication trivially true)
//
// This file tests the VIOLATION case.
// req is set to 1 via NBA in the always_ff block.
// ack is a free input wire (not driven), so req=1 but ack could be 0 → violation.

`default_nettype none

module temporal_assert_t11 (
    input  logic       clk,
    input  logic       rst,
    input  logic       ack
);
    logic req;

    // req is registered; under reset it's 0, otherwise it's 1
    always_ff @(posedge clk) begin
        if (rst)
            req <= 1'b0;
        else
            req <= 1'b1;
    end

    // Concurrent assertion: whenever req is high, ack must also be high.
    // This CAN be violated: req=1 (rst=0) but ack=0.
    assert property (@(posedge clk) req |-> ack);

endmodule
