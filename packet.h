#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <array>

enum class PacketType : uint8_t { Setup, Data };

class CommonHeader{
    public:
        PacketType type;
        int max_hops;
};

struct SphinxHeader;
struct SphinxPayload;
struct FSPayload;
struct AHDR;
struct DataPayload;


class SetupPacket {
    public:
        CommonHeader head;
        std::chrono::system_clock::time_point EXP;
        std::unique_ptr<SphinxHeader> sphinx_header;
        std::unique_ptr<SphinxPayload> sphinx_payload;
        std::unique_ptr<FSPayload> fs_payload;

        SetupPacket();
        ~SetupPacket();
        SetupPacket(SetupPacket&&) noexcept;
        auto operator=(SetupPacket&&) noexcept -> SetupPacket&;

};

class DataPacket {
    public:
        CommonHeader head;
        std::array<uint8_t, 16> nonce;
        std::unique_ptr<AHDR> ahdr;
        std::unique_ptr<DataPayload> data_payload;

        DataPacket();
        ~DataPacket();
        DataPacket(DataPacket&&) noexcept;
        auto operator=(DataPacket&&) noexcept -> DataPacket&;
};
