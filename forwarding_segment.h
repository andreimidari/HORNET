#include <openssl/sha.h>
#include <openssl/evp.h>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <array>

using Key = std::array<uint8_t, 16>;
using FS = std::array<uint8_t, 32>;

namespace {
    using CipherCtxPtr =
        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

    void WriteBe64(std::uint8_t* dst, std::uint64_t value){
        for(std::size_t i {0}; i < 8; ++i){
            const auto shift = static_cast<unsigned>((7U - i) * 8U);
            dst[i] = static_cast<std::uint8_t>((value >> shift)& 0xFFU);
        }
    }
};


Key derive_prp_key(const std::string& SV){
    std::array<std::uint8_t, EVP_MAX_MD_SIZE> hash{};
    unsigned int hash_len {0};

    if(EVP_Digest(SV.data(), SV.size(), hash.data(), &hash_len, EVP_sha256(), nullptr) != 1
        || hash_len < Key{}.size()){
        throw std::runtime_error("EVP_Digest SHA256 failed");
    }

    Key key{};
    memcpy(key.data(), hash.data(), key.size());
    return key;
}

std::array<uint8_t, 32> serialize_state(const std::array<uint8_t, 16>& s, const std::array<uint8_t, 8>& R,
   std::chrono::system_clock::time_point EXP ){
       std::array<uint8_t, 32> plain{};
       memcpy(plain.data(), s.data(), s.size());
       memcpy(plain.data() + 16, R.data(), R.size());

       const auto seconds =
           std::chrono::duration_cast<std::chrono::seconds>(EXP.time_since_epoch()).count();
       if( seconds < 0){
           throw std::invalid_argument("EXP cannot be before UNIX epoch");
       }

       WriteBe64(plain.data() + 24, static_cast<std::uint64_t>(seconds));
       return plain;

   }


FS FS_CREATE(const std::string& SV, const std::array<uint8_t, 16>& s,
    const std::array<uint8_t, 8>& R, std::chrono::system_clock::time_point EXP){
        const Key key = derive_prp_key(SV);
        const auto plain = serialize_state(s, R, EXP);


        FS out{};
        CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
        if(!ctx){
            throw std::runtime_error("EVP_CIPHER_CTX_new failed");
        }

        if(EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_cfb128(), nullptr, key.data(), nullptr) != 1){
            throw std::runtime_error("EVP_EncryptInit_ex failed");
        }

        int out_len {0};
        if(EVP_EncryptUpdate(ctx.get(), out.data(), &out_len, plain.data(), static_cast<int>(plain.size())) != 1){
            throw std::runtime_error("EVP_EncryptUpdate failed");
        }

        int final_len {0};
        if(EVP_EncryptFinal_ex(ctx.get(), out.data() + out_len, &final_len) != 1){
            throw std::runtime_error("EVP_EncryptFinal_ex failed");
        }
        return out;
}
