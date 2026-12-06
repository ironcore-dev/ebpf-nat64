// SPDX-FileCopyrightText: Contributors to the IronCore project
// SPDX-License-Identifier: Apache-2.0


#ifndef NAT64_RUNNING_THREAD_H
#define NAT64_RUNNING_THREAD_H

#include <pthread.h>

int nat64_create_running_threads(void);
int nat64_stop_running_threads(void);


#endif
