#include "forwarding_segment.h"

#include <openssl/evp.h>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <array>

namespace {
    constexpr std::uint8_t kFeistelRounds{4};

    using CipherCtxPtr =
        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
    using HalfBlock =
        std::array<std::uint8_t, 16>;


    void WriteBe64(std::uint8_t* dst, std::uint64_t value){
        for(std::size_t i {0}; i < 8; ++i){
            const auto shift = static_cast<unsigned>((7U - i) * 8U);
            dst[i] = static_cast<std::uint8_t>((value >> shift)& 0xFFU);
        }
    }

    std::uint64_t ReadBe64(const std::uint8_t* src){
        std::uint64_t value{0};
        for(std::size_t i{0}; i < 8; ++i){
            value = (value << 8U) | static_cast<std::uint64_t>(src[i]);
        }
        return value;
    }

    void XorHalf(HalfBlock& left,const HalfBlock& right){
        for(std::size_t i{0}; i < left.size(); ++i){
            left[i] = static_cast<uint8_t>(left[i] ^ right[i]);
        }
    }

    HalfBlock FeistelRound(const Key& key, std::uint8_t round, const HalfBlock& input){
        std::array<std::uint8_t, 17> round_input{};
        round_input[0] = round;
        std::memcpy(round_input.data() + 1, input.data(), input.size());

        std::array<std::uint8_t, EVP_MAX_MD_SIZE> mac{};
        std::size_t mac_len{0};

        if(EVP_Q_mac(nullptr, "HMAC", nullptr, "SHA256", nullptr, key.data(), key.size(), round_input.data(), round_input.size(),
            mac.data(), mac.size(), &mac_len) == nullptr || mac_len < HalfBlock{}.size()){
                throw std::runtime_error("EVP_Q_mac failed in FeistelRound");
        }

        HalfBlock out{};
        std::memcpy(out.data(), mac.data(), out.size());
        return out;
    }

    FS EncryptPrp(const Key& key, const std::array<std::uint8_t, 32>& plain){
       HalfBlock left{};
       HalfBlock right{};
       std::memcpy(left.data(), plain.data(), left.size());
       std::memcpy(right.data(), plain.data() + 16, right.size());

       for(std::uint8_t round{0}; round < kFeistelRounds; ++round){
           const HalfBlock f_out = FeistelRound(key, round, right);
           XorHalf(left, f_out);
           std::swap(left, right);
       }

       FS out{};
       std::memcpy(out.data(), left.data(), left.size());
       std::memcpy(out.data() + 16, right.data(), right.size());
       return out;
    }

    std::array<std::uint8_t, 32> DecryptPrp(const Key& key, const FS& fs){
        HalfBlock left{};
        HalfBlock right{};
        std::memcpy(left.data(), fs.data(), left.size());
        std::memcpy(right.data(), fs.data() + 16, right.size());

        for(std::uint8_t step{kFeistelRounds}; step > 0; --step){
            const auto round = static_cast<uint8_t>(step - 1U);
            std::swap(left, right);
            const HalfBlock f_out = FeistelRound(key, round, right);
            XorHalf(left, f_out);
        }

        std::array<std::uint8_t, 32> plain{};
        std::memcpy(plain.data(), left.data(), left.size());
        std::memcpy(plain.data() + 16, right.data(), right.size());
        return plain;
    }

    std::optional<FSState> DeserializeState(const std::array<std::uint8_t, 32>& plain){
        FSState state{};
        std::memcpy(state.s.data(), plain.data(), state.s.size());
        std::memcpy(state.R.data(), plain.data() + 16, state.R.size());

        const std::uint64_t exp_seconds = ReadBe64(plain.data() + 24);
        constexpr auto kMaxSeconds =
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::time_point::max().time_since_epoch()).count();
        if(exp_seconds > static_cast<std::uint64_t>(kMaxSeconds)){
            return std::nullopt;
        }
        state.EXP = std::chrono::system_clock::time_point{
            std::chrono::seconds{static_cast<std::uint64_t>(exp_seconds)}
        };
        return state;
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
        return EncryptPrp(derive_prp_key(SV), serialize_state(s, R, EXP));
}

std::optional<FSState> FS_OPEN(const std::string& SV, const FS& fs){
    return DeserializeState(DecryptPrp(derive_prp_key(SV), fs));
}
