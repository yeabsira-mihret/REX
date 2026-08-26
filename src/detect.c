/*
 * REX - Reverse Engineering Explorer
 * Copyright 2026 Yeabsira Mihret
 * SPDX-License-Identifier: Apache-2.0
 */

#include "rex.h"

void detect_type(const unsigned char *data, size_t size, char *type, char *detail) {
    if (size >= 4) {
        if (data[0]==0x7f && data[1]=='E' && data[2]=='L' && data[3]=='F') {
            strcpy(type,"ELF"); strcpy(detail,"Unix/Linux binary"); return;
        }
        if (data[0]=='M' && data[1]=='Z') {
            strcpy(type,"PE"); strcpy(detail,"Windows PE/COFF"); return;
        }
        if (data[0]=='P' && data[1]=='K' && data[2]==0x03 && data[3]==0x04) {
            strcpy(type,"ZIP"); strcpy(detail,"ZIP/JAR/APK"); return;
        }
        if (data[0]=='%' && data[1]=='P' && data[2]=='D' && data[3]=='F') {
            strcpy(type,"PDF"); strcpy(detail,"Adobe PDF"); return;
        }
        if (data[0]=='#' && data[1]=='!') {
            strcpy(type,"Script"); strcpy(detail,"Shebang script"); return;
        }
    }
    strcpy(type,"Unknown"); strcpy(detail,"");
}
