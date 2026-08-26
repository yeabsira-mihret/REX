// REX - Reverse Engineering Explorer
// Copyright 2026 Yeabsira Mihret
// SPDX-License-Identifier: Apache-2.0


/*
 Example YARA rules for testing REX.
 Usage: python3 rex.py sample.bin --yara rules/example.yar
*/

rule REX_Test_URL_String
{
    meta:
        author = "REX project"
        description = "Detects embedded example URLs in test artifacts"

    strings:
        $u = "http://" ascii wide

    condition:
        $u
}

rule REX_Test_Payload_Marker
{
    meta:
        author = "REX project"
        description = "Matches the canonical REX payload marker string"

    strings:
        $m = "REX_PAYLOAD_MARKER" ascii

    condition:
        $m
}

rule REX_High_Entropy_Blob
{
    meta:
        author = "REX project"
        description = "Flags files dominated by high-entropy data"

    condition:
        math.entropy(0, filesize) > 7.5
}

