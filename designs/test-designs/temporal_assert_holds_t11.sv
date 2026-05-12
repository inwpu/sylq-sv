// Test for T-11: temporal SVA |-> with NO violation.
//
// ack is always assigned the same value as req_out, so
//   req_out |-> ack  ≡  req_out |-> req_out  (tautology on this path)
// Expected result: no assertion violation.

`default_nettype none

module temporal_assert_holds_t11 (
    input  logic clk,
    input  logic rst,
    input  logic data_in
);
    logic req_out;
    logic ack;

    always_ff @(posedge clk) begin
        if (rst) begin
            req_out <= 1'b0;
            ack     <= 1'b0;
        end else begin
            req_out <= data_in;
            ack     <= data_in;   // ack mirrors req_out — implication always holds
        end
    end

    // req_out |-> ack: whenever req_out is high, ack is also high (trivially true here).
    assert property (@(posedge clk) req_out |-> ack);

endmodule
