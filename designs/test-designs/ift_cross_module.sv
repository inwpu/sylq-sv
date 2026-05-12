// IFT cross-module test: secret_key is in submodule A (key_store), data_out is in submodule B (data_path)
// Flow path: key_store.secret_key (TAINT) --(register, 1 cycle)--> key_store.key_out
//            --(T-21 wire kw)--> data_path.key_in --(register, 1 cycle)--> data_path.data_out
//
// Requires 2 cycles (both FFs are registered paths) and taint injected at instance level.
//
// Run command:
//   python main.py --sv 2 \
//     --taint-source ift_cross_module.ks.secret_key \
//     --taint-sink   ift_cross_module.dp.data_out   \
//     designs/test-designs/ift_cross_module.sv
//
// Expected result: IFT TAINT FLOW DETECTED
//
// IFT limitation note: taint injected at the top-level port (ift_cross_module.secret_key)
// does not automatically propagate into submodule instance stores. Injection must target
// the exact hierarchical instance path where the signal is registered (ift_cross_module.ks.secret_key).

module key_store (
    input  logic       clk,
    input  logic       rst,
    input  logic [7:0] secret_key,   // taint source: inject here
    output logic [7:0] key_out
);
    always_ff @(posedge clk or posedge rst) begin
        if (rst) key_out <= 8'b0;
        else     key_out <= secret_key;
    end
endmodule

module data_path (
    input  logic       clk,
    input  logic       rst,
    input  logic [7:0] key_in,
    input  logic [7:0] plain,
    output logic [7:0] data_out      // taint sink: check here
);
    always_ff @(posedge clk or posedge rst) begin
        if (rst) data_out <= 8'b0;
        else     data_out <= key_in ^ plain;   // key leaks through XOR
    end
endmodule

module ift_cross_module (
    input  logic       clk,
    input  logic       rst,
    input  logic [7:0] secret_key,
    input  logic [7:0] plain,
    output logic [7:0] out
);
    logic [7:0] kw;

    key_store ks (
        .clk(clk), .rst(rst),
        .secret_key(secret_key),
        .key_out(kw)
    );

    data_path dp (
        .clk(clk), .rst(rst),
        .key_in(kw),
        .plain(plain),
        .data_out(out)
    );
endmodule
