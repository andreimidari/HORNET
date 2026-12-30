#include "fs_payload.h"

#include <cstring>
#include <memory>
#include <cstddef>
#include <array>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <cstdint>
#include <stdexcept>
#include <string_view>
#include "forwarding_segment.h"


namespace{
    using CipherCtxPtr =
        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    using MdCtxPtr =
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

    using PayloadBytes = std::array<uint8_t, kFSPayloadSize>;
    using MacTag = std::array<uint8_t, kMacSize>;

    PayloadBytes Flatten(const FSPayload& payload){
        PayloadBytes bytes{};
        for(std::size_t i{0}; i < kMaxPathLength; ++i){
            const std::size_t offset = i * kFSBlockSize;
            memcpy(bytes.data() + offset, payload[i].fs.data(), payload[i].fs.size());
            memcpy(bytes.data() + offset + payload[i].fs.size(), payload[i].mac.data(), payload[i].mac.size());
        }
        return bytes;
    }

    void Unflatten(const PayloadBytes& out, FSPayload& payload){
        for(std::size_t i{0}; i < kMaxPathLength; ++i){
            const std::size_t offset = i * kFSBlockSize;
            memcpy(payload[i].fs.data(), out.data() + offset, payload[i].fs.size());
            memcpy(payload[i].mac.data() , out.data() + offset + payload[i].fs.size(), payload[i].mac.size());
        }

    }

    Key DeriveSubkey(const HopSecret& s, std::string_view label){
        std::array<std::uint8_t, EVP_MAX_MD_SIZE> hash{};
        unsigned int hash_len{0};

        MdCtxPtr ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
        if(!ctx){
            throw std::runtime_error("EVP_MD_CTX_new failed");
        }

        if(EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1 ||
            EVP_DigestUpdate(ctx.get(), label.data(), label.size()) != 1 ||
            EVP_DigestUpdate(ctx.get(), s.data(), s.size()) != 1 ||
            EVP_DigestFinal_ex(ctx.get(), hash.data(), &hash_len) != 1 ||
            hash_len < Key{}.size()){
                throw std::runtime_error("DriveSubkey failed");
            }

        Key key{};
        memcpy(key.data(), hash.data(), key.size());
        return key;
    }

    MacTag ComputeMac(const Key& mac_key, const FS& fs){
        std::array<std::uint8_t, EVP_MAX_MD_SIZE> full_mac{};
        std::size_t mac_len{0};

        if(EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, mac_key.data(), mac_key.size(),
            fs.data(), fs.size(), full_mac.data(), full_mac.size(), &mac_len) == nullptr){
                throw std::runtime_error("EVP_Q_MAC (HMAC-SHA256) failed");
        }

        MacTag tag{};
        memcpy(tag.data(), full_mac.data(), tag.size());
        return tag;
    }

    Key derive_prg_key(const HopSecret& s){
        std::array<std::uint8_t, EVP_MAX_MD_SIZE> hash{};
        unsigned int hash_len {0};

        if(EVP_Digest(s.data(), s.size(), hash.data(), &hash_len, EVP_sha256(), nullptr) != 1
            || hash_len < Key{}.size()){
            throw std::runtime_error("EVP_Digest SHA256 failed");
        }

        Key key{};
        memcpy(key.data(), hash.data(), key.size());
        return key;
    }

    void XorCtr(const Key& key, FSPayload& payload){
        const PayloadBytes in = Flatten(payload);
        PayloadBytes out{};
        constexpr std::array<std::uint8_t, 16> kZeroIv{};

        CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);

        if(!ctx){
            throw std::runtime_error("EVP_CIPHER_CTX_new failed");
        }

        if(EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_ctr(), nullptr, key.data(), kZeroIv.data()) != 1){
            throw std::runtime_error("EVP_EncryptInit_ex failed");
        }

        int out_len {0};
        if(EVP_EncryptUpdate(ctx.get(), out.data(), &out_len, in.data(), static_cast<int>(in.size())) != 1){
            throw std::runtime_error("EVP_EncryptUpdate failed");
        }

        int final_len {0};
        if(EVP_EncryptFinal_ex(ctx.get(), out.data() + out_len, &final_len) != 1 || out_len + final_len != static_cast<int>(in.size())){
            throw std::runtime_error("EVP_EncryptFinal_ex failed");
        }

        Unflatten(out, payload);
    }
}



FSPayload INIT_FS_PAYLOAD(){
    FSPayload payload{};
    for(auto& block : payload){
        if(RAND_bytes(block.fs.data(), static_cast<int>(block.fs.size())) != 1 ||
            RAND_bytes(block.mac.data(), static_cast<int>(block.mac.size())) != 1){
                throw std::runtime_error("RAND_bytes failed");
            }
    }
    return payload;
}

void ADD_FS(FSPayload& payload, const FS& fs, const HopSecret& s){
    for(std::size_t i{kMaxPathLength - 1}; i > 0; --i){
        payload[i] = payload[i - 1];
    }

    const Key mac_key = DeriveSubkey(s, "hornet-fs-mac");
    payload[0] = FSBlock{.fs=fs, .mac=ComputeMac(mac_key, fs)};

    const Key enc_key = DeriveSubkey(s, "hornet-fs-prg");
    XorCtr(enc_key, payload);
}

std::optional<std::vector<FS>> RETRIEVE_FSES(FSPayload& payload, std::span<const HopSecret> hop_secrets){
    if(hop_secrets.size() > kMaxPathLength) return std::nullopt;

    std::vector<FS> result(hop_secrets.size());

    for(std::size_t i{hop_secrets.size()}; i > 0; --i){
        const std::size_t hop = i - 1;
        const HopSecret& s = hop_secrets[hop];

        const Key enc_key = DeriveSubkey(s, "hornet-fs-prg");
        XorCtr(enc_key, payload);

        const Key mac_key = DeriveSubkey(s, "hornet-fs-mac");
        const MacTag expected = ComputeMac(mac_key, payload[0].fs);
        if(CRYPTO_memcmp(expected.data(), payload[0].mac.data(), kMacSize) != 0){
            return std::nullopt;
        }

        result[hop] = payload[hop].fs;

        for(std::size_t j{0}; j < kMaxPathLength - 1; ++j){
            payload[j] = payload[j + 1];
        }
        payload[kMaxPathLength - 1] = FSBlock{};
    }

    return result;
}
