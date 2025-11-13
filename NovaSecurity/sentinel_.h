//===-- Security/sentinel_.h ------------------------------------*- C++ -*-===//
//
//                 IPSA Software: Sentinel LDK implementation
//
// Copyright (c) 2021 IPSA Power Ltd. All rights reserved.
//===----------------------------------------------------------------------===//
/**
 * @file sentinel_.h
 * @author Luc Valade
 * @brief Sentinel API for IPSA, definition of "private" data
 */
//===----------------------------------------------------------------------===//
/** This file respects modern coding style and formating, to be in line with
 * the IPSA X project.
 * It was formated thanks to clang-format, with the belowed parameters: 
# Clang format based on Google style
BasedOnStyle: Google
# Stroustrup brace breaking style: function, else & catch
BreakBeforeBraces: Stroustrup
# Force pointer to the type for C++
DerivePointerAlignment: false
PointerAlignment: Left
 */
//===----------------------------------------------------------------------===//
#ifndef SENTINEL__H
#define SENTINEL__H

typedef hasp_u32_t hasp_size_t;

namespace Sentinel {

/// IPSA Power vendor code
static const unsigned char vendorCode[] {
    "NEWG5ZrvOjuHbneoSmw2QE+vUZp9ycu1kDlFP+TFyYaicazzUO/"
    "ininslgsEzQrzKjS3V2LeCi6oFVYjvHW0pJGfxpoDgCiLIt+O6+pyS87+"
    "VPOR9h0Om9ZuJU8mVcD+Kx0ipYMqwXeY2AW3llp/3kR/olF/"
    "V2PIxBeDMDSff0XggNu1u+HFEo+uYlHdC5k+"
    "FrHcPX8fDuQzqYLJSfQcTdL8ZVXdEdAuTh76kGVOBF/"
    "6Kn+CEE5a1sNOGF7bqsA30KDQoZ6cj96HknxO1Vtf0pCu2hTIQm2P/"
    "bAQINrc93QxBmJWe1hWIZjty6o4u2fCLQyC7/"
    "nMVpeWjrMd7dgvVLEbcbrsMPeE16JfCYsjGxL7CGW4XOAG6LmFUU0Banfi1kzDoEcstTI15/"
    "PffDW+"
    "P6Em46krep4Kj6iOQpSEkijFXSweCnSMBIU08sZhttdax16B48IZ53gWQNM8mqLUy8nxo3W1hj"
    "ztn9eri3HD/+yVDHEm4gj4kx3as5XFfkdByP3vojBNLpsAhhVjdhP6ByCBbIneGubVYwFRJ9/"
    "D40YAXMNH9JsolyycP4iRsYkpr1YyO8iIZaoZgv56bvlIMmUx5QDIFXner2iYgs+"
    "MZT92GBgSEyMaW2OlTK6BM3sRHfwCsTgyrsamEo9asl3zQEqPCLo0ACzJQHDHsguqDNWb8BL1T"
    "8BquIVGaB0fdn7hvHi7VgcvCblTUIaShNUwXF4992PGsQDaxr5H/"
    "asUm8sq82mcrcyrtfU1N93UgC+ix/"
    "NcuicSDYMt0CD0xYGI9ZqFTRGVEwD2EQfpcSsDmTnR0wwZWTlJrgFZHEY2HvlELKFm/"
    "C7oj1FwPkFJkMasy/ztsIlZxVbEjecuEeYn2nSRox3/"
    "0nj1RUNHZ3iOIJ3d5ZdXliJd7zxW7wFBYXa+jDbe+5w1AK6f8yTZ/"
    "3iFvQvbF5J2dgQElEaM1wkqm7RaW80QGekCI06ar9/2AjASeg=="};

static const hasp_size_t busbarLimit_address {0x0000};
static const hasp_size_t endOfSupport_address {0x0010};

}  // namespace Sentinel

#endif // SENTINEL__H