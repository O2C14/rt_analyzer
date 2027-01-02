// Self-contained Bluetooth cryptographic primitives:
// - FIPS-197 AES-128 block cipher
// - BLE Session Key derivation (SK = e(LTK, SKD)) and AES-128-CCM (MIC verify)
// - Classic BR/EDR E0 4-LFSR stream cipher and Secure Connections AES-CCM
// - Hex / BD_ADDR parsing helpers
#pragma once
#include <array>
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

namespace rta {

// FIPS-197 AES-128 single-block encryption (big-endian 16-byte key and block).
void aes128_encrypt_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);

// BLE Session Key derivation (Bluetooth Core Spec Vol 6 Part E §1):
//   ltk_be:  16-byte LTK in standard MSB-first (display/Wireshark) order.
//   skd_ota: 16-byte SKDm(8) || SKDs(8) in OTA LSB-first order.
// Returns 16-byte session key SK in MSB-first order ready for AES-CCM.
std::array<uint8_t, 16> ble_derive_sk(const uint8_t ltk_be[16], const uint8_t skd_ota[16]);

// BLE Legacy Pairing Short Term Key derivation (Bluetooth Core Spec Vol 3 Part H §2.2.4 s1):
//   tk_be:     16-byte Temporary Key (MSB-first; all zeros for Just Works).
//   srand_ota: 16-byte Responder Pairing Random (OTA LSB-first).
//   mrand_ota: 16-byte Initiator Pairing Random (OTA LSB-first).
// Returns 16-byte STK in MSB-first order.
std::array<uint8_t, 16> ble_legacy_derive_stk(const uint8_t tk_be[16],
                                              const uint8_t srand_ota[16],
                                              const uint8_t mrand_ota[16]);

// BLE AES-128-CCM encryption (for unit tests & verification).
//   sk_be: 16-byte session key (MSB-first).
//   iv_ota: 8-byte IVm(4) || IVs(4) (OTA LSB-first).
//   pkt_counter: 39-bit packet counter.
//   dir_c2p: true for Central->Peripheral (dirBit=1), false for Peripheral->Central (dirBit=0).
//   hdr0: BLE Data Channel PDU header byte 0 (AAD = hdr0 & 0xE3).
//   plaintext: input plaintext bytes.
//   ciphertext_plus_mic_out: output ciphertext + 4-byte MIC.
bool ble_ccm_encrypt(const uint8_t sk_be[16], const uint8_t iv_ota[8],
                     uint64_t pkt_counter, bool dir_c2p, uint8_t hdr0,
                     const uint8_t* plaintext, size_t len,
                     std::vector<uint8_t>& ciphertext_plus_mic_out);

// BLE AES-128-CCM decryption + 4-byte MIC verification.
//   ciphertext_plus_mic: encrypted payload including trailing 4-byte MIC (len >= 5).
//   Returns true iff MIC matches; plaintext_out has size (len - 4).
bool ble_ccm_decrypt(const uint8_t sk_be[16], const uint8_t iv_ota[8],
                     uint64_t pkt_counter, bool dir_c2p, uint8_t hdr0,
                     const uint8_t* ciphertext_plus_mic, size_t len,
                     std::vector<uint8_t>& plaintext_out);

// Classic BR/EDR E0 stream cipher keystream generator (Bluetooth Core Spec Vol 2 Part H §2.4).
//   kc_prime: encryption key (1..16 bytes, LSB-first).
//   bd_addr:  6-byte master BD_ADDR (LSB-first: LAP[0..2], UAP[3], NAP[4..5]).
//   clk26:    26-bit master clock CLK[26:1].
//   nbytes:   number of keystream bytes to generate.
void bredr_e0_keystream(const uint8_t* kc_prime, size_t kc_len,
                        const uint8_t bd_addr[6], uint32_t clk26,
                        uint8_t* out_ks, size_t nbytes);

// Classic BR/EDR E0 XOR encrypt/decrypt (symmetric).
void bredr_e0_crypt(const uint8_t* kc_prime, size_t kc_len,
                    const uint8_t bd_addr[6], uint32_t clk26,
                    const uint8_t* in, size_t nbytes,
                    std::vector<uint8_t>& out);

// Classic BR/EDR Legacy SAFER+ E1 authentication (Vol 2 Part H §3.3):
//   Derives 4-byte SRES and 12-byte ACO from 16-byte Link Key, 16-byte AU_RAND, 6-byte BD_ADDR.
void bredr_e1(const uint8_t key[16], const uint8_t rand16[16],
              const uint8_t bd_addr[6], uint8_t sres_out[4], uint8_t aco_out[12]);

// Classic BR/EDR Legacy SAFER+ E3 encryption key generation (Vol 2 Part H §3.3):
//   Derives 16-byte Kc from 16-byte Link Key, 16-byte EN_RAND, 12-byte COF (ACO).
void bredr_e3(const uint8_t key[16], const uint8_t en_rand[16],
              const uint8_t cof[12], uint8_t kc_out[16]);

// Classic BR/EDR Legacy E0 key size reduction Kc -> Kc' (Vol 2 Part H §4.3):
//   key_size_bytes in [1..16]; for L=16, kc_prime_out == kc.
void bredr_kc_to_kc_prime(const uint8_t kc[16], int key_size_bytes,
                          uint8_t kc_prime_out[16]);

// Classic BR/EDR Secure Connections AES-CCM (Bluetooth Core Spec Vol 2 Part H §9.1).
// Builds the 13-byte ACL-U nonce:
//   nonce[0..3] = pld_counter[31:0] (LE)
//   nonce[4]    = (dir_p2c << 5) | (zero_len_cont << 4) | pld_counter[35:32]
//   nonce[5..12]= iv_le[0..7] (LSB-first ACO)
void bredr_ccm_build_nonce(const uint8_t iv_le[8], uint64_t pld_counter,
                           bool dir_p2c, bool zero_len_cont, uint8_t nonce13[13]);

// Classic BR/EDR ACL-U AES-CCM encryption (B1 omits 2-byte AAD length per Vol 2 Part H §9.1).
bool bredr_ccm_encrypt(const uint8_t key_be[16], const uint8_t iv_le[8],
                       uint64_t pld_counter, bool dir_p2c,
                       uint8_t lt_addr, uint8_t ptype, uint8_t llid,
                       const uint8_t* plaintext, size_t len,
                       std::vector<uint8_t>& cipher_plus_mic_out);

// Classic BR/EDR ACL-U AES-CCM decryption + 4-byte MIC verification (using IV + counter).
bool bredr_ccm_decrypt(const uint8_t key_be[16], const uint8_t iv_le[8],
                       uint64_t pld_counter, bool dir_p2c,
                       uint8_t lt_addr, uint8_t ptype, uint8_t llid,
                       const uint8_t* cipher_plus_mic, size_t len,
                       std::vector<uint8_t>& plaintext_out);

// Classic BR/EDR ACL-U AES-CCM decryption with explicit 13-byte nonce.
bool bredr_ccm_decrypt_nonce(const uint8_t key_be[16], const uint8_t nonce13[13],
                             uint8_t lt_addr, uint8_t ptype, uint8_t llid,
                             const uint8_t* cipher_plus_mic, size_t len,
                             std::vector<uint8_t>& plaintext_out);


// FIPS 180-4 SHA-256 and RFC 2104 HMAC-SHA-256.
std::array<uint8_t, 32> sha256(const uint8_t* data, size_t len);
std::array<uint8_t, 32> hmac_sha256(const uint8_t* key, size_t key_len,
                                    const uint8_t* msg, size_t msg_len);

// Bluetooth Core Spec Vol 2 Part H §7.7 BR/EDR Secure Connections key derivation:
//   h4(W, keyID, A1, A2) -> 16-byte device auth key
std::array<uint8_t, 16> bredr_sc_h4(const uint8_t lk_be[16], const uint8_t key_id[4],
                                    const uint8_t a1_be[6], const uint8_t a2_be[6]);
//   h5(S, R1, R2) -> SRES1(4B), SRES2(4B), ACO(8B)
void bredr_sc_h5(const uint8_t lk_be[16], const uint8_t r1_be[16], const uint8_t r2_be[16],
                 uint8_t sres1_out[4], uint8_t sres2_out[4], uint8_t aco_out[8]);
//   h3(W, "btak", A1, A2, ACO) -> 16-byte AES-CCM session key Kc (MSB-first)
std::array<uint8_t, 16> bredr_sc_h3(const uint8_t lk_be[16],
                                    const uint8_t a1_be[6], const uint8_t a2_be[6],
                                    const uint8_t aco_be[8]);
// Full BR/EDR SC derivation: h4(W,"btdk",A_C,A_P) -> h5(K_auth, R_C_be, R_P_be) -> h3(W,"btak",A_C,A_P,ACO).
// Inputs r_c_ota and r_p_ota are 16-byte OTA LSB-first LMP_au_rand values.
// Outputs sres_c_ota / sres_p_ota (4-byte OTA LSB-first), aco_be (8B MSB-first),
// iv_le (8B LSB-first = reverse(aco_be)), and kc_be (16B MSB-first AES-128 key).
void bredr_sc_derive_kc(const uint8_t lk_be[16],
                        const uint8_t a_c_be[6], const uint8_t a_p_be[6],
                        const uint8_t r_c_ota[16], const uint8_t r_p_ota[16],
                        uint8_t sres_c_ota[4], uint8_t sres_p_ota[4],
                        uint8_t aco_be[8], uint8_t iv_le[8], uint8_t kc_be[16]);

// Utility helpers for hex strings (ignores spaces, ':', '-', "0x" prefix).
bool hex_to_bytes(const std::string& hex, std::vector<uint8_t>& out);
std::string bytes_to_hex(const uint8_t* data, size_t len, bool uppercase = true);
std::string bytes_to_hex(const std::vector<uint8_t>& data, bool uppercase = true);
// Normalize a target string (e.g., "0x50655dab" -> "0x50655DAB", "aa:bb:cc:dd:ee:ff" -> "AA:BB:CC:DD:EE:FF").
std::string normalize_target_str(const std::string& s);

}  // namespace rta
