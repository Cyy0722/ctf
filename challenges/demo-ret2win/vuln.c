#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

void win(void) {
    const char *flag = getenv("ZC_FLAG");
    if (!flag) flag = "ZC_FLAG is not set (run through the zc runner or export ZC_FLAG)";
    puts("Congratulations! You win!");
    puts(flag);
    fflush(stdout);
}

int main(void) {
    char buf[64];
    puts("Welcome to zc demo ret2win");
    printf("Input: ");
    fflush(stdout);
    read(0, buf, 200);
    puts("Bye");
    return 0;
}
