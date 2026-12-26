//
// Crypto self-test pass-through (TZ command 0x3e).
//

#include "recovery_internal.h"
#include <memory>
#include <stdio.h>
#include <string.h>

using namespace npetsec;

#define DRIVER_COMMAND_CRYPTO_TEST 0x3e

//
// Request: five DWORD header {selector0, selector1, selector2, input
// bytes, output capacity}, the input data, then three trailing bytes.
// Reply: {result, returned bytes, data..., three trailing bytes}.
//
#define CRYPTO_TEST_REQUEST_HEADER_BYTES 20
#define CRYPTO_TEST_REQUEST_EXTRA_BYTES  23
#define CRYPTO_TEST_REPLY_DATA_OFFSET    8
#define CRYPTO_TEST_REPLY_EXTRA_BYTES    11

//
// Original 0x1e389.
//
extern "C" NPETSEC_STATUS NPETSEC_ExecuteCryptoTest(
    uint32_t selector0, uint32_t selector1, uint32_t selector2,
    const void *input, uint32_t input_bytes, void *output,
    uint32_t *output_bytes, uint32_t *result)
{
    return boundary([&]() {
        enter_export("NPETSEC_ExecuteCryptoTest");

        if (!input && input_bytes)
            throw Error(30002, "dataIn is null.");

        if (!output && output_bytes)
            throw Error(30002, "dataOut is null.");

        //
        // The original requires usable count/result pointers without
        // checking them.
        //
        const uint32_t request_bytes = input_bytes + CRYPTO_TEST_REQUEST_EXTRA_BYTES;
        const uint32_t reply_bytes = *output_bytes + CRYPTO_TEST_REPLY_EXTRA_BYTES;
        std::unique_ptr<unsigned char[]> request(new unsigned char[request_bytes]);
        std::unique_ptr<unsigned char[]> reply(new unsigned char[reply_bytes]);

        const uint32_t header[] = {selector0, selector1, selector2, input_bytes, *output_bytes};
        memcpy(request.get(), header, sizeof(header));

        if (input)
            memcpy_s(request.get() + CRYPTO_TEST_REQUEST_HEADER_BYTES, input_bytes, input, input_bytes);

        //
        // Three trailing heap bytes in each packet are not initialized by
        // the caller.
        //
        g_channel->vtable->execute(g_channel,
                                   DRIVER_COMMAND_CRYPTO_TEST,
                                   request.get(),
                                   request_bytes,
                                   reply.get(),
                                   reply_bytes);

        uint32_t returned_bytes;
        memcpy(&returned_bytes, reply.get() + 4, 4);

        if (*output_bytes < returned_bytes) {
            char message[100];
            sprintf_s(message, "Returned test data response data too large: %d bytes", returned_bytes);
            throw Error(10001, message);
        }

        *output_bytes = returned_bytes;

        if (output)
            memcpy_s(output, *output_bytes, reply.get() + CRYPTO_TEST_REPLY_DATA_OFFSET, *output_bytes);

        memcpy(result, reply.get(), 4);
    });
}
