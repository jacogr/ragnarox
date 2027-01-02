# Copyright (c) 2026, 2027 ragnarox contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Frozen proof and shard data for independent native recovery checks.

RXC1 comes from the two 0218dca archives retained in legacy.py at
69e245f. RXC2 comes from the corresponding pristine rx_custody runs
at 69e245f, before the native test migration. For each profile take
the sole C value with its 32-byte identity and trailing digest intact,
then encode zlib.compress(value, 9) as base64. Duties, catalog and time
are encoded separately by native_custody.py.
"""

import base64
import zlib


COLUMNS = {
    ("tiny", "RXC1"): (
        "eNoT67/XUCVzSqf0yt+tK/ZxBSdKHLa5qXgoPN5dY1/UjpNPohhwgi4eBjIAK5xVGadh/Lf4iV4M88rt"
        "t/x5Pkdv9I5Z27u6nHnFTMcXikERTFB1Cr+PPf/Se/N5dOWzmV9qfjnfPcWwRty0U8uTLSJtH3P4gXIF"
        "5T4+J0X/xkj1ywrnwhZsfzDJcKLytP6p019w81VwCMV1VM3WLM9fytRtuHzJJvYX0Y5mcx8EhMS+K9oe"
        "tW9nQuxO09YILoZRMApGwSgYBdQEsDK8NSKV91JANKvj6Xax87kxVxTnvvwdWrRMWTD85dIzpT/sFPR+"
        "/0hUK2/4bB3wPc/o09als31CZAUjYw5v6Hj15OV7uY9T/0wYDc1RMApGwShABq0RvKOBMApGwSgYBaMl"
        "6ygYBaNgFIyOCoyCUTAKRsEIbbuOzmiNglEwCkYBtUvW0TbrKBgFo2AUUBcwQmmFPM992a5lKrz8j+pc"
        "v0++FL3Oo+TS2xjWLRNZf6uvtXHx573dO2XN6tmSWpYapTdYtgi+KGgVtGUwnPfxi0j298MP7gIAdJHa"
        "4Q=="
    ),
    ("tiny", "RXC2"): (
        "eNo7GfT2eJB1bHnBVq2keRyyLsfz6161mjw5F+RSrmkov/1hFANuwMhABmCCswyKpO4K/f5RHTTl+7uI"
        "8yc4p6x1Fc9odfa/ufEoz1qu104wlQq75G9dC3mh/nK1mX3P5Zf9OQc0FubcWtN0Z4H7XG/9zbnSCi5P"
        "p3x63vM/m+Ow61aF/MkB82R6b3OHhH3unLgn/bLKNYnpCTKr5apTytN5z5uWvguZton7q4/PTiGHhUFv"
        "ZFc0OOa3RjCMglEwCkbBKKAqgJXhoyXsKBgFo2AUUBuMlqyjYBSMglEwWrKOglEwCkbBYAejowKjYBSM"
        "glEw2nYdBaNgFIyC0ZJ1FIyCUTAKRiqALSdT4FE9ncX5vuGzpzVXxceSr4KNh9bcPRRa/v9KDecUl4Vx"
        "kSkTfx+dI252fX/Pwrd17De9gt+0/y/4Lr8m1H67VO/855cAaYZ4ig=="
    ),
    ("full", "RXC1"): (
        "eNpLmtLUtUy+gu/rgz6hrZUqP/c5HMm8cE7n1Mee69N2hd4pZ1I9l7+Y7/SVNboGc5XSggt/b/ZdtOZg"
        "0AEm8fzQS2a3I445WHMyQIDCKvELfUciNqrVuaTx3/OMKD9y8su1mlu5stdVvkf85uUCKnAz3uv/apJV"
        "8P3c935FFjErdufu2MbRqJs7lWfjxt8q3gpHtq8+faNt+4TLdb5LP04N+XG1S6dgw+7H3PEBAocV/A0b"
        "FEz2lh96x1Oier9JT9qvtrjXILBcyPTv/iXTbztHboyd0KKwKfKsA4clg5G46VT9/+11u60uxm+Zd0PB"
        "3V6G1eE7r2Wwgr75zpeP21MiRCMKzSa/qTHt3XFv0rcjJVP9329+/8nxZ57ChnsfWj15M7Xn/zewC7/n"
        "0SR2dvGca4kLStSFvt27Wm7HoVBzf94qQZkvekYBhxbeOtCWaN4Xt/3bw3Mbb2r+rFF9/HW6ArOu8nOb"
        "jbsm50gYb3ptuP7VJycPuafXeUxetW5RfuUrob31yJZ/82sCnunOOVvxpWjhne07pq+8N6Uw46dLu+yq"
        "XZqiPKfuM8ABE5TmOXJ84TQWRin//paHp3lW1CBUoHCwK0c2EEWGERZ3+j2Pjs5Pv6fp9H3j7G+MDV2R"
        "uVdT/hXcY1d9OeFH3Jrnj17OZvX70d05wVpwgvBTqxVXdFwXzPGwDLp/eknp17fbL60FAHqhAq8="
    ),
    ("full", "RXC2"): (
        "eNprUpff+Wbp1+XPHjjPkSvq43df4subErlDZe85O5UavXV3mBgYfoTPltj1ZmGgbVfr83VvI7oXTwu9"
        "c7djriDj9K9/cptyTnExQICCm4zt5ktcR0KjT719/HvikgO7PkoHny9fOv/zPItosd7jOgrPl1ldSf+t"
        "sYD9/UEej09aHEnLu5t/h1qo/LWylT5jHt6mcK9urw9X2FXmuhOdU7Jcnn59HRnOoD9pnpLqFeOp3/ft"
        "rlXw295v9dBT4+yaTXMN2LuOciX9mZ5alJrMf9/o9luGqZqrFUIyT5ctTZ/l8FhXRUn7pOCWGVuDru2O"
        "eqM+9fp8ziNxRcYK3PNXa9qyL5XTe6ay89zfiznvHz+Tbq63V10c8uws60bjTQrJhloMn6NDM57aXql0"
        "SeGf/c70n+b9hrA/CSp8me6B3/4oTOPKk35qpLny7JmUOo7bt7/zJwX0XTvYJOd82j3o0lexaAWRK6eU"
        "Na685v+6T0Qzd4eHzNK6wFgfJ4/nHFWOATdWnd3qMO/Z/W1S+juZ73vUOIglN4U5726KdcyMS77f9U1M"
        "a6PrMkIhTkg/DwMSYILSKIK4OSQqZ4RFfrnWFTvvdRuOmPhe6vu8eoJLD+teVdOMCYrdtYqHdqrMXlt8"
        "7qvbz4RYsb+L9ZLz9h96dENEOW+ykE/Nv++7Dv5RM9EEAH8PAdA="
    ),
}


def column(full, legacy):
    """Select the immutable packed column independently of the current assignment."""
    encoded = COLUMNS["full" if full else "tiny", "RXC1" if legacy else "RXC2"]
    return zlib.decompress(base64.b64decode(encoded, validate=True))
