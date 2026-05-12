// Smoke test: immediate SVA assertions inside an always block
// Purpose: verify SylQ-SV correctly detects, evaluates, and checks assertions
//
// Expected results:
//   Assertions found: 2
//   Result: No violation (both assertions always hold by construction)
//
// Design: 2-bit saturating counter
//   - count saturates at 3 (no wrap on overflow)
//   - count saturates at 0 (no wrap on underflow)
//
// Cross-validation: yosys elaborates cleanly with no warnings.

`default_nettype none

module smoke_assert (
    input  logic       clk,
    input  logic       rst,
    input  logic       load,
    input  logic       up,
    input  logic [1:0] data_in,
    output logic [1:0] count
);

    always @(posedge clk) begin
        if (rst) begin
            count <= 2'b00;
        end else if (load) begin
            count <= data_in;
        end else if (up) begin
            // Saturating increment: stop at 3 (2'b11)
            if (count != 2'b11)
                count <= count + 2'b01;
        end else begin
            // Saturating decrement: stop at 0
            if (count != 2'b00)
                count <= count - 2'b01;
        end

        // Assertion A: count is always in [0, 3] — 2-bit range invariant
        // Always holds because count is a 2-bit register.
        // Verifies SylQ-SV correctly evaluates unsigned comparison to a Z3 expr.
        assert (count <= 2'b11);

        // Assertion B: data_in is always in the valid 2-bit range
        // Always holds because data_in is declared as logic [1:0].
        // Verifies SylQ-SV correctly handles input-port assertions.
        assert (data_in <= 2'b11);
    end

endmodule
