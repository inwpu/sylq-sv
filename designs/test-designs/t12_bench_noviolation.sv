// T-12 parallel-exploration benchmark — no violation, all paths explored.
// 8 independent always_ff blocks, each with 4 conditional branches (4 paths).
// Total: 8 × 4 = 32 parallel Z3 feasibility checks during exploration.
// All assertions hold by construction (2-bit / bounded outputs).

`default_nettype none
module t12_bench_noviolation (
    input  logic        clk,
    input  logic        rst,
    input  logic [7:0]  din,
    input  logic        sel0, sel1, sel2, sel3,
    input  logic        en0, en1, en2, en3,
    output logic [1:0]  q0, q1, q2, q3, q4, q5, q6, q7
);
    // 8 independent 2-bit registers — each output is trivially in [0,3]

    always_ff @(posedge clk) begin
        if (rst)       q0 <= 2'd0;
        else if (sel0) q0 <= din[1:0];
        else if (en0)  q0 <= q0 + 2'd1;
        else           q0 <= q0;
        assert (q0 <= 2'd3);
    end

    always_ff @(posedge clk) begin
        if (rst)       q1 <= 2'd0;
        else if (sel1) q1 <= din[3:2];
        else if (en1)  q1 <= q1 + 2'd1;
        else           q1 <= q1;
        assert (q1 <= 2'd3);
    end

    always_ff @(posedge clk) begin
        if (rst)       q2 <= 2'd0;
        else if (sel2) q2 <= din[5:4];
        else if (en0)  q2 <= q2 - 2'd1;
        else           q2 <= q2;
        assert (q2 <= 2'd3);
    end

    always_ff @(posedge clk) begin
        if (rst)       q3 <= 2'd0;
        else if (sel3) q3 <= din[7:6];
        else if (en1)  q3 <= q3 + 2'd1;
        else           q3 <= q3;
        assert (q3 <= 2'd3);
    end

    always_ff @(posedge clk) begin
        if (rst)       q4 <= 2'd0;
        else if (en2)  q4 <= din[1:0];
        else if (sel0) q4 <= q4 + 2'd1;
        else           q4 <= q4;
        assert (q4 <= 2'd3);
    end

    always_ff @(posedge clk) begin
        if (rst)       q5 <= 2'd0;
        else if (en3)  q5 <= din[3:2];
        else if (sel1) q5 <= q5 - 2'd1;
        else           q5 <= q5;
        assert (q5 <= 2'd3);
    end

    always_ff @(posedge clk) begin
        if (rst)       q6 <= 2'd0;
        else if (sel2) q6 <= din[5:4];
        else if (en2)  q6 <= q6 + 2'd1;
        else           q6 <= q6;
        assert (q6 <= 2'd3);
    end

    always_ff @(posedge clk) begin
        if (rst)       q7 <= 2'd0;
        else if (sel3) q7 <= din[7:6];
        else if (en3)  q7 <= q7 - 2'd1;
        else           q7 <= q7;
        assert (q7 <= 2'd3);
    end

endmodule
