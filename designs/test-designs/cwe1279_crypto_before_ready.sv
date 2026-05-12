// CWE-1279: Cryptographic Operations Run Before Supporting Units Are Ready
//
// Vulnerability pattern:
//   A cipher module activates its output (cipher_valid = 1) and latches a
//   ciphertext on every clock edge, even when the key-generation unit has
//   not yet signalled readiness (key_ready = 0).  Any consumer reading
//   cipher_valid will incorrectly believe the ciphertext is trustworthy.
//
// Bug location: cipher_valid is driven to 1'b1 unconditionally instead of
//               being gated by key_ready.
//
// Security assertion (should be VIOLATED):
//   "The cipher output is only valid when the key-generation unit is ready."
//   Formally: !(cipher_valid && !key_ready)
//
// Expected SylQ-SV result: ASSERTION VIOLATION FOUND
//   Counterexample: key_ready=0, cipher_valid=1
//
// Cross-validation with Yosys:
//   yosys -p "read_verilog -sv $file; hierarchy -check; proc; opt; stat"
//   Yosys elaboration succeeds and the synthesis graph shows the
//   missing key_ready gate on cipher_valid — confirming the structural bug.

module cwe1279_crypto_before_ready (
    input  logic        clk,
    input  logic        rst,
    input  logic        key_ready,    // asserted by key-gen unit when key is valid
    input  logic [7:0]  plaintext,
    output logic [7:0]  ciphertext,
    output logic        cipher_valid
);

    // Simplified cipher: XOR with a pseudo-key derived from the plaintext.
    // In a real design this would be AES/ChaCha; the vulnerability is the
    // same regardless of the cipher algorithm.
    logic [7:0] pseudo_key;
    assign pseudo_key = 8'hA5;   // stand-in for a real key register

    always @(posedge clk) begin
        if (rst) begin
            ciphertext   <= 8'h00;
            cipher_valid <= 1'b0;
        end else begin
            // Compute the ciphertext
            ciphertext <= plaintext ^ pseudo_key;

            // BUG (CWE-1279): cipher_valid is set unconditionally.
            // Fix would be: cipher_valid <= key_ready;
            cipher_valid <= 1'b1;

            // Security assertion: cipher output must only be valid once the
            // key-generation unit signals readiness.
            // This assertion will be VIOLATED because cipher_valid can be 1
            // even when key_ready = 0.
            assert (!(cipher_valid && !key_ready));
        end
    end

endmodule
