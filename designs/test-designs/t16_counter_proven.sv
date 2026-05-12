// T-16 k-induction test: counter invariant that requires induction to prove.
//
// Design: 4-bit saturating counter in [0, 9].
// Assertion: count <= 9 — true by construction, provable by induction.
//
// Yosys+smtbmc can compile this and prove it with k-induction.
// Expected result: smtbmc status = PROVED (temporal induction successful).

`default_nettype none

module t16_counter_proven (
    input  logic clk,
    input  logic rst
);
    logic [3:0] count;

    always @(posedge clk) begin
        if (rst) begin
            count <= 4'd0;
        end else if (count < 4'd9) begin
            count <= count + 4'd1;
        end
        // count stays in [0,9] by the if-condition above
        assert (count <= 4'd9);
    end

endmodule
