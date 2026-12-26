# SPDX-FileCopyrightText: 2026 Florian Mücke
# SPDX-License-Identifier: GPL-3.0-only
# Project: https://github.com/fmuecke/launch-as

add_library(launch_as_windowborders STATIC
    AccountWindowBorders.cpp
    AccountWindowBorders.h
)
add_library(launch_as::windowborders ALIAS launch_as_windowborders)

configure_launch_as_module(launch_as_windowborders "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(launch_as_windowborders
    PUBLIC
        launch_as::common
    PRIVATE
        Advapi32
        Dwmapi
        User32
)
