// T-16 k-induction test: counter assertion that fails.
//
// Design: 2-bit wrapping counter.
// Assertion: count < 3 — VIOLATED when count wraps to 3 after 3 increments.
//
// Yosys+smtbmc can compile this and find a BMC counterexample at step 3.
// Expected result: smtbmc status = FAILED (BMC counterexample).

`default_nettype none

module t16_counter_violated (
    input  logic clk,
    input  logic rst
);
    logic [1:0] count;

    always @(posedge clk) begin
        if (rst) begin
            count <= 2'd0;
        end else begin
            count <= count + 2'd1;  // wraps: 0→1→2→3→0→...
        end
        // Violated when count reaches 3 (2'b11)
        assert (count < 2'd3);
    end

endmodule
