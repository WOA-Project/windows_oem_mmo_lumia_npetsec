//
// terminal_response.cpp
//
// Terminal response ("TermResp") exports: ask the secure service for the
// size of, and then the contents of, a signed terminal response.
//

#include "recovery_internal.h"
#include "sec_constants.h"

#include <memory>
#include <string.h>

using namespace npetsec;

//
// Wire sizes of the two terminal-response requests.
//

#define TERMRESP_MASK_BYTES          16
#define TERMRESP_CHALLENGE_BYTES     136
#define TERMRESP_SIZE_REQUEST_BYTES  (1 + TERMRESP_MASK_BYTES)    // 17
#define TERMRESP_REQUEST_BYTES       188

//
// Offsets inside the 188-byte terminal-response request. Bytes 153..155 are
// zero padding that aligns the capacity field.
//

#define TERMRESP_OFFSET_SELECTION    0
#define TERMRESP_OFFSET_MASK         1
#define TERMRESP_OFFSET_CHALLENGE    17
#define TERMRESP_OFFSET_CAPACITY     156

//
// NPETSEC_GetTerminalResponseSize
//
// Request:  { uint8 selection, uint8 mask[16] } (17 bytes).
// Response: uint32 size, published to *length.
//

extern "C" NPETSEC_STATUS NPETSEC_GetTerminalResponseSize(uint8_t selection,
                                                         const void *mask16,
                                                         uint32_t *length)
{
    return boundary([&]() {
        LogContext context("TermResp");
        enter_export("NPETSEC_GetTerminalResponseSize");

        unsigned char request[TERMRESP_SIZE_REQUEST_BYTES];

        request[TERMRESP_OFFSET_SELECTION] = selection;
        memcpy_s(request + TERMRESP_OFFSET_MASK, TERMRESP_MASK_BYTES, mask16, TERMRESP_MASK_BYTES);

        uint32_t responseSize = 0;

        g_channel->vtable->execute(g_channel,
                                   SecCmdTerminalResponseSize,
                                   request,
                                   TERMRESP_SIZE_REQUEST_BYTES,
                                   &responseSize,
                                   4);

        *length = responseSize;
    });
}

//
// NPETSEC_GetTerminalResponse
//
// Request:  { uint8 selection, uint8 mask[16], uint8 challenge[136],
//             pad[3], uint32 capacity } (188 bytes).
// Response: { uint32 returned, uint8 data[returned] }.
//
// On input *length is the capacity of buffer; on success it receives the
// number of bytes returned by the service.
//

extern "C" NPETSEC_STATUS NPETSEC_GetTerminalResponse(uint8_t selection,
                                                     const void *mask16,
                                                     const void *challenge136,
                                                     void *buffer,
                                                     uint32_t *length)
{
    return boundary([&]() {
        LogContext context("TermResp");
        enter_export("NPETSEC_GetTerminalResponse");

        uint32_t responseBytes = *length + 7;
        std::unique_ptr<unsigned char[]> response(new unsigned char[responseBytes]());
        unsigned char request[TERMRESP_REQUEST_BYTES] = {};

        request[TERMRESP_OFFSET_SELECTION] = selection;
        memcpy_s(request + TERMRESP_OFFSET_MASK, TERMRESP_MASK_BYTES, mask16, TERMRESP_MASK_BYTES);

        memcpy_s(request + TERMRESP_OFFSET_CHALLENGE,
                 TERMRESP_CHALLENGE_BYTES,
                 challenge136,
                 TERMRESP_CHALLENGE_BYTES);

        memcpy(request + TERMRESP_OFFSET_CAPACITY, length, 4);

        g_channel->vtable->execute(g_channel,
                                   SecCmdTerminalResponse,
                                   request,
                                   TERMRESP_REQUEST_BYTES,
                                   response.get(),
                                   responseBytes);

        uint32_t returned;

        memcpy(&returned, response.get(), 4);
        memcpy_s(buffer, *length, response.get() + 4, returned);
        *length = returned;
    });
}
