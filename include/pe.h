/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */


#ifndef PE_H
#define PE_H

#include <stdint.h>

#pragma pack(push, 1)

/* DOS Header */
typedef struct {
    uint16_t e_magic;          // "MZ"
    uint8_t  _reserved[58];    // Skip to e_lfanew
    int32_t  e_lfanew;         // Offset to NT headers
} IMAGE_DOS_HEADER;

/* COFF File Header */
typedef struct {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
} IMAGE_FILE_HEADER;

/* Section Header */
typedef struct {
    uint8_t  Name[8];

    union {
        uint32_t PhysicalAddress;
        uint32_t VirtualSize;
    } Misc;

    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
} IMAGE_SECTION_HEADER;

#pragma pack(pop)

#endif /* PE_H */
