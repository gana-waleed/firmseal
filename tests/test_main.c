/*
 * test_main.c - runs every test suite and reports the totals.
 */
#include <stdio.h>

#include "harness.h"

int main(void)
{
    printf("FirmSeal unit tests\n");
    printf("===================\n");

    fs_test_suite_crypto();
    fs_test_suite_image();
    fs_test_suite_boot();
    fs_test_suite_tamper();

    return fs_test_summary();
}
