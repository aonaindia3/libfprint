
examples = [
    'enroll',
    'identify',
    'img-capture',
    'manage-prints',
    'verify',
]

foreach example: examples
    executable(example,
        [ example + '.c', 'storage.c', 'utilities.c' ],
        dependencies: [
            libfprint_dep,
            glib_dep,
        ],
    )
endforeach

executable('cpp-test',
    'cpp-test.cpp',
    dependencies: libfprint_dep,
)

# Ends a capture the way fprintd does when its client vanishes (used by the
# goodixtls hardware tests to catch re-entrancy deadlocks).
executable('reentrant-cancel',
    'reentrant-cancel.c',
    dependencies: [
        libfprint_dep,
        glib_dep,
    ],
)

# No-finger check that the driver can start this sensor (used by install.sh).
executable('goodix-selftest',
    'goodix-selftest.c',
    dependencies: [
        libfprint_dep,
        glib_dep,
    ],
)
