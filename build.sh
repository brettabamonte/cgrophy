#!/usr/bin/env bash

set -euo pipefail

archiver="ar"
compiler="clang"
compile_args=("-std=c89" "-Iinclude")
link_args=()
target="bin"
conf="release"
tests="false"
clean="false"

clean()
{
    cd $target
    rm "*.o"  "*.lib"  "*.exe"  "*.dll"  "*.pdb" "*.ilk" "*.obj" "*.exp"
    cd -
}

flatten()
{
    local array=("$@")
    local array_length=${#array[@]}
    local idx=0
    for item in "${array[@]}"; do
        printf %s "$item"
        if (( idx+1 < array_length )); then
            printf " "
        fi
        idx+=1
    done
}

build_libraries()
{
    compile_args_library_specific="-c"

    $compiler -o $target/sha1.o $(flatten "${compile_args[@]}") $(flatten "${compile_args_library_specific[@]}") src/sha1.c
    $archiver rcs $target/libsha1.a $target/sha1.o

    $compiler -o $target/sha256.o $(flatten "${compile_args[@]}") $(flatten "${compile_args_library_specific[@]}") src/sha256.c
    $archiver rcs $target/libsha256.a $target/sha256.o

    $compiler -o $target/hash.o $(flatten "${compile_args[@]}") $(flatten "${compile_args_library_specific[@]}") src/hash.c
    $compiler -o $target/hmac.o $(flatten "${compile_args[@]}") $(flatten "${compile_args_library_specific[@]}") src/hmac.c
    $archiver rcs $target/libhmac.a $target/hmac.o $target/hash.o
}

build_tests()
{
    additional_compile_args="-DSHA1_TEST -DSHA256_TEST -DHMAC_TEST -L$target -lhmac -lsha1 -lsha256"
    test_files="tests/test_runner.c tests/sha256.c tests/sha1.c tests/hmac.c"
    $compiler -o $target/test_runner $test_files $(flatten "${compile_args[@]}") $additional_compile_args
}


usage() {
    echo Build Cgrophy from the command line. Requires the appropriate version of clang/gcc to be installed.
    echo
    echo  Available flags:
    echo   -h Display this help message
    echo   -d Set the configuration to Debug
    echo   -z Compile tests
    echo   -t Target
    echo   -c Clean previous build artifacts 
    exit 127
}

while getopts "hdzt:c" opt; do
    case "$opt" in
        h)
            usage
            ;;
        c)
            clean="true"
            ;;
        z)
            tests="true"
            ;;
        d)
            conf="debug"
            ;;
        t)
            target=$OPTARG
            ;;
        \?)
            echo "invalid option: -$OPTARG" >&2
            exit 1
            ;;
        *)
            echo "invalid argument"
            exit 1
            ;;
    esac
done

# check release mode
if [[ $conf == "debug" ]]; then
    compile_args+=(" -O0 -g")
elif [[ $conf == "release" ]]; then
    compile_args+=(" -O3")
fi

# build static libraries
build_libraries

# check if tests need to be compiled
if [[ $tests == "true" ]]; then
    build_tests
fi
