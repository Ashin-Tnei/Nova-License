#pragma once

#include "sentinel/hasp_api_cpp.h"
//#include "Hasp/hasp_api.h"
//#include "hasp_api.h"
#include "rapidxml.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
// #include <cstdlib>
#include <cstring>
#include <ctime>
// #include <exception>
#include <forward_list>
#include <iomanip>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <time.h>
#include <unordered_map>
#include <utility>

#ifdef _WIN32
#ifdef __GNUC__
#define _WIN32_WINNT 0x0501
#endif
#include <winsock2.h>

#include <iphlpapi.h>
#include <windows.h>
#else
#include <linux/if_ether.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif