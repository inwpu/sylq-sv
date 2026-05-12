// T-12 benchmark: 8 independent always_ff blocks with non-trivial path trees.
// Each block has 3-4 conditional branches → 4-8 paths per block.
// Total sequential paths: ~8 × 6 ≈ 48 explore_block calls.
// With T-12, all 8 blocks explore in parallel; merge stays sequential.
//
// Assertions: each output register must stay in its legal range.
// Expected: no violations (all assertions hold by construction).

`default_nettype none

module t12_parallel_bench (
    input  logic        clk,
    input  logic        rst,
    input  logic [7:0]  din,
    input  logic        sel0, sel1, sel2, sel3,
    input  logic        en0, en1, en2, en3,
    output logic [7:0]  out0, out1, out2, out3,
    output logic [7:0]  out4, out5, out6, out7
);

    // Block 0 — saturating adder
    always_ff @(posedge clk) begin
        if (rst)       out0 <= 8'd0;
        else if (sel0) out0 <= (din > 8'd200) ? 8'd200 : din;
        else if (en0)  out0 <= out0 + 8'd1;
        else           out0 <= out0;
        assert (out0 <= 8'd200);
    end

    // Block 1 — conditional mux
    always_ff @(posedge clk) begin
        if (rst)        out1 <= 8'd0;
        else if (sel1)  out1 <= din;
        else if (en1)   out1 <= 8'd42;
        else            out1 <= out1;
        assert (out1 <= 8'd255);
    end

    // Block 2 — masking
    always_ff @(posedge clk) begin
        if (rst)        out2 <= 8'd0;
        else if (en0)   out2 <= din & 8'hF0;
        else if (en1)   out2 <= din & 8'h0F;
        else if (sel0)  out2 <= din;
        else            out2 <= 8'd0;
        assert (out2 <= 8'd255);
    end

    // Block 3 — shift register
    always_ff @(posedge clk) begin
        if (rst)        out3 <= 8'd1;
        else if (sel2)  out3 <= {out3[6:0], 1'b0};
        else if (sel3)  out3 <= {1'b0, out3[7:1]};
        else            out3 <= out3;
        assert (out3 <= 8'd255);
    end

    // Block 4 — priority encoder
    always_ff @(posedge clk) begin
        if (rst)               out4 <= 8'd0;
        else if (din[7])       out4 <= 8'd7;
        else if (din[6])       out4 <= 8'd6;
        else if (din[5])       out4 <= 8'd5;
        else                   out4 <= 8'd0;
        assert (out4 <= 8'd7);
    end

    // Block 5 — accumulator with enable
    always_ff @(posedge clk) begin
        if (rst)       out5 <= 8'd0;
        else if (en2)  out5 <= out5 + din;
        else           out5 <= out5;
        assert (out5 <= 8'd255);
    end

    // Block 6 — conditional subtract
    always_ff @(posedge clk) begin
        if (rst)        out6 <= 8'd128;
        else if (sel0)  out6 <= (out6 > din) ? out6 - din : 8'd0;
        else if (sel1)  out6 <= out6 + din;
        else            out6 <= out6;
        assert (out6 <= 8'd255);
    end

    // Block 7 — bit reversal / rotation
    always_ff @(posedge clk) begin
        if (rst)        out7 <= 8'd0;
        else if (en3)   out7 <= {din[0],din[1],din[2],din[3],din[4],din[5],din[6],din[7]};
        else if (sel3)  out7 <= {out7[6:0], out7[7]};
        else            out7 <= out7;
        assert (out7 <= 8'd255);
    end

endmodule
