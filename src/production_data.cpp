//
// production_data.cpp
//
// Production data: "key:value" lines in DPP item 8 (\MMO\product.dat).
// The device type item is additionally pushed to the security driver.
//
// Original object 0x782c/0x7b90: {LogContext "ProdData", borrowed channel}.
//

#include "dpp_internal.h"
#include "item_policy.h"
#include "lifecycle_internal.h"

#include <ctype.h>
#include <string.h>
#include <algorithm>
#include <memory>
#include <string>

namespace npetsec {

namespace {

#define DRIVER_COMMAND_DEVICE_TYPE 0x42

#define DPP_PRODUCT_DATA "\\MMO\\product.dat"

#define PRODUCTION_DATA_LAST     7
#define PRODUCTION_DATA_TYPE     6
#define PRODUCTION_DATA_CAPACITY 100

//
// Device type record sent with command 0x42: {0x40, 12, char[12]} in a
// 0x17-byte heap block (three unwritten tail bytes are transmitted).
//

#define DEVICE_TYPE_RECORD_TAG    0x40
#define DEVICE_TYPE_LENGTH        12
#define DEVICE_TYPE_REQUEST_BYTES 0x17

//
// Production data keys in item order (original table 0x10085a54).
//

const char *const production_data_keys[PRODUCTION_DATA_LAST + 1] = {
    "HWID", "LPSN", "MC", "BTR", "CTR", "ODR", "TYPE", "RECD",
};

struct ProdData {
    LogContext log;
    Channel *channel;
    explicit ProdData(Channel *transport) : log("ProdData"), channel(transport) {}
};

//
// Original 0x8ef0 (0x8db8 then 0x8c90): strip trailing, then leading
// isspace() characters.  Characters are passed to isspace() as plain
// (signed) char values, as by the original's ptr_fun(isspace).
//
std::string trim(std::string text)
{
    const auto not_space = [](char c) { return !isspace(c); };

    text.erase(std::find_if(text.rbegin(), text.rend(), not_space).base(), text.end());
    text.erase(text.begin(), std::find_if(text.begin(), text.end(), not_space));
    return text;
}

//
// Whole product.dat, NUL-terminated (new[] of size + 1).
//
std::unique_ptr<char[]> read_product_data(Channel *channel)
{
    const uint32_t size = dpp_file_size(channel, DPP_PRODUCT_DATA);
    std::unique_ptr<char[]> data(new char[size + 1]);

    dpp_read_file(channel, DPP_PRODUCT_DATA, 0, data.get(), size);
    data[size] = '\0';
    return data;
}

//
// Split the next line off in place (the '\n' is overwritten with NUL).
//
char *next_line(char *&cursor)
{
    char *line = cursor;

    for (; *cursor; ++cursor) {
        if (*cursor == '\n') {
            *cursor++ = '\0';
            break;
        }
    }

    return line;
}

//
// Original 0x248f4.  Scan product.dat for the trimmed key.  An empty line
// (including the end of the file) ends the scan unsuccessfully; lines
// without ':' are skipped.
//
std::string prod_data_get_value(ProdData *data, const std::string &name)
{
    const std::string key = trim(name);
    std::unique_ptr<char[]> content(read_product_data(data->channel));
    char *cursor = content.get();

    for (;;) {
        if (*cursor == '\0') {
            throw Error(30003, "No value provisioned for given key.");
        }

        const std::string line(next_line(cursor));
        const size_t colon = line.find(':');

        if (colon == std::string::npos) {
            continue;
        }

        const std::string found_key = trim(line.substr(0, colon));

        if (key == found_key) {
            return trim(line.substr(colon + 1));
        }
    }
}

//
// Original 0x240ec.  Rewrite product.dat with every "key:value" line
// re-emitted trimmed (lines without ':' are dropped), the matching key's
// value replaced, or the pair appended when the key is new.  The result
// replaces DPP item 8.
//
void prod_data_set_value(ProdData *data, const std::string &name, const std::string &text)
{
    const std::string key = trim(name);
    const std::string value = trim(text);
    std::unique_ptr<char[]> content(read_product_data(data->channel));
    std::string updated;
    bool written = false;
    char *cursor = content.get();

    while (*cursor) {
        const std::string line(next_line(cursor));
        const size_t colon = line.find(':');

        if (colon == std::string::npos) {
            continue;
        }

        const std::string found_key = trim(line.substr(0, colon));
        const std::string found_value = trim(line.substr(colon + 1));

        if (key == found_key) {
            updated += found_key + ':' + value + '\n';
            written = true;

        } else {
            updated += found_key + ':' + found_value + '\n';
        }
    }

    if (!written) {
        updated += key + ':' + value + '\n';
    }

    dpp_write(data->channel, DPP_PRODUCT_DATA, updated.c_str(),
              static_cast<uint32_t>(updated.size()), DppWriteReplace);
}

//
// Original 0x24e2c.  Push the device type to the security driver.  The
// text is copied with strncpy_s(record, 12, text, 12), exactly as in the
// original (a 12-character or longer type is a CRT parameter error).
//
void prod_data_set_device_type(ProdData *data, const char *type)
{
    std::unique_ptr<unsigned char[]> request(new unsigned char[DEVICE_TYPE_REQUEST_BYTES]);
    const uint32_t header[2] = {DEVICE_TYPE_RECORD_TAG, DEVICE_TYPE_LENGTH};
    char *record = reinterpret_cast<char *>(request.get() + sizeof(header));

    memcpy(request.get(), header, sizeof(header));
    memset(record, 0, DEVICE_TYPE_LENGTH);
    strncpy_s(record, DEVICE_TYPE_LENGTH, type, DEVICE_TYPE_LENGTH);
    data->channel->vtable->execute(data->channel, DRIVER_COMMAND_DEVICE_TYPE, request.get(),
                                   DEVICE_TYPE_REQUEST_BYTES, 0, 0);
}

//
// Original 0x24f0c.  Only the upper bound is checked (signed compare);
// a negative item makes the original dereference a word in front of the
// key table (small integers, so an access violation).  The recovery
// rejects it like an item above the range instead.
//
void prod_data_read_item(ProdData *data, int32_t item, char *value)
{
    if (item > PRODUCTION_DATA_LAST || item < 0) {
        throw Error(30002, "Invalid production data id provided.");
    }

    const std::string found = prod_data_get_value(data, production_data_keys[item]);

    strncpy_s(value, PRODUCTION_DATA_CAPACITY, found.c_str(), PRODUCTION_DATA_CAPACITY - 1);
    value[PRODUCTION_DATA_CAPACITY - 1] = '\0';
}

//
// Original 0x25008.
//
void prod_data_write_item(ProdData *data, int32_t item, const char *value)
{
    if (item > PRODUCTION_DATA_LAST || item < 0) {
        throw Error(30002, "Invalid production data id provided.");
    }

    if (item == PRODUCTION_DATA_TYPE) {
        prod_data_set_device_type(data, value);
    }

    prod_data_set_value(data, production_data_keys[item], value);
}

}

}

using namespace npetsec;

//
// NPETSEC_GetProductionData (original 0x189f8).  value receives at most 99
// characters plus NUL; no CAM item policy applies to reading.
//

extern "C" NPETSEC_STATUS NPETSEC_GetProductionData(int32_t item, char *value)
{
    return boundary([&]() {
        enter_export("NPETSEC_GetProductionData");

        ProdData data(g_channel);
        prod_data_read_item(&data, item, value);
    });
}

//
// NPETSEC_SetProductionData (original 0x188e8).  The item policy is
// checked before the data pointer.
//

extern "C" NPETSEC_STATUS NPETSEC_SetProductionData(int32_t item, const char *value)
{
    return boundary([&]() {
        enter_export("NPETSEC_SetProductionData");

        authorize_production_item(g_config, item);

        if (!value) {
            throw Error(30002, "data is null.");
        }

        ProdData data(g_channel);
        prod_data_write_item(&data, item, value);
    });
}

//
// NPETSEC_SetProductionDataUnchecked (original 0x187c4).  Items 1 (LPSN),
// 3 (BTR) and 4 (CTR) skip the item policy.
//

extern "C" NPETSEC_STATUS NPETSEC_SetProductionDataUnchecked(int32_t item, const char *value)
{
    return boundary([&]() {
        enter_export("NPETSEC_SetProductionDataUnchecked");

        if (item != 3 && item != 4 && item != 1) {
            authorize_production_item(g_config, item);
        }

        if (!value) {
            throw Error(30002, "data is null.");
        }

        ProdData data(g_channel);
        prod_data_write_item(&data, item, value);
    });
}
