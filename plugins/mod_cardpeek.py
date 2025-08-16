#!/usr/bin/env python3
import asyncio

async def handle_data(log, data, state):
    log("Received NFC data for analysis: " + data.hex())
    try:
        # Prepare a temporary Lua script to analyze the data using CardPeek's Lua extensions
        # This assumes data is an APDU or NFC frame bytes; in real-life, it can be parsed as EMV structure
        lua_script = """
local bytes = bytes.new(8, "{}")
local asn1 = asn1.parse(bytes)
log.print(log.INFO, "Data hex: " .. bytes:to_hex())
log.print(log.INFO, "ASN.1 parse result: " .. asn1:to_string())
load('emv.lua')
-- Custom EMV analysis on bytes; adapt emv.lua for bytes input if needed
emv_parse_from_bytes(bytes) -- Assume a custom function in modified emv.lua for offline analysis
        """.format(data.hex())
        with open('/tmp/cardpeek_analyze.lua', 'w') as f:
            f.write(lua_script)
        process = await asyncio.create_subprocess_exec(
            "cardpeek", "-c", "-r", "0", "-e", "load('/tmp/cardpeek_analyze.lua');",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await process.communicate()
        if process.returncode == 0:
            log("CardPeek analysis output: " + stdout.decode())
        else:
            log("CardPeek analysis error (code {}): {}".format(process.returncode, stderr.decode()))
    except Exception as e:
        log("CardPeek analysis error: " + str(e))
    return data  # Return unchanged data to allow relay, while analysis is logged