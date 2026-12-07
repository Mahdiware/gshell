#include "cli/cli.h"
#include "utils/duration.h"

int main(int argc, char **argv)
{
    gs_elapsed_start();
    return cli_main(argc, argv);
}
