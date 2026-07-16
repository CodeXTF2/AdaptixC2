#pragma once

#include <windows.h>

#ifndef PROFILE_STRUCT
#define PROFILE_STRUCT

// Proxy type definitions
#define PROXY_TYPE_NONE     0
#define PROXY_TYPE_HTTP     1
#define PROXY_TYPE_HTTPS    2

#define ROTATION_MODE_ROUND_ROBIN 0
#define ROTATION_MODE_FALLBACK    1
#define ROTATION_MODE_RANDOM      2

typedef struct {
	ULONG  servers_count;
	BYTE** servers;
	WORD*  ports;
	BOOL   use_ssl;
	BYTE*  http_method;
	ULONG  uri_count;
	BYTE** uris;
	BYTE*  parameter;
	ULONG  ua_count;
	BYTE** user_agents;
	BYTE*  http_headers;
	ULONG  ans_pre_size;
	ULONG  ans_size;
	ULONG  hh_count;
	BYTE** host_headers;
	BYTE   rotation_mode;   // ROTATION_MODE_*
	BYTE   proxy_type;      // 0=none, 1=http, 2=https
	BYTE*  proxy_host;
	WORD   proxy_port;
	BYTE*  proxy_username;
	BYTE*  proxy_password;
#if defined(BEACON_OPENMALLEABLEHTTP)
	BYTE*  malleable_profile_text;
	BYTE*  rsa_public_n;
	BYTE*  rsa_public_e;
#endif
} ProfileHTTP;

typedef struct {
	BYTE* pipename;
	BYTE* rsa_public_n;
	BYTE* rsa_public_e;
} ProfileSMB;

typedef struct {
	BYTE* prepend;
	WORD  port;
	BYTE* rsa_public_n;
	BYTE* rsa_public_e;
} ProfileTCP;

#define DNS_MODE_UDP           0
#define DNS_MODE_DOH           1
#define DNS_MODE_UDP_FALLBACK  2
#define DNS_MODE_DOH_FALLBACK  3

typedef struct {
	ULONG  domain_count;
	BYTE** domains;
	BYTE* resolvers;
	BYTE* doh_resolvers;
	BYTE* qtype;       
	ULONG pkt_size;     
	ULONG label_size;   
	ULONG ttl;          
	BYTE* encrypt_key;  
	ULONG burst_enabled;
	ULONG burst_sleep;
	ULONG burst_jitter;
	ULONG dns_mode;
	ULONG rotation_mode;
	BYTE* user_agent;
	BYTE* rsa_public_n;
	BYTE* rsa_public_e;
} ProfileDNS;

typedef struct {
	BYTE* bof_name;
	BYTE* bof_data;
	ULONG bof_data_size;
} ProfileUDC2Bof;

#define UDC2_BOF_STRATEGY_ROUND_ROBIN 0
#define UDC2_BOF_STRATEGY_FALLBACK    1
#define UDC2_BOF_STRATEGY_RANDOM      2

typedef struct {
	ULONG bof_strategy;
	ULONG bof_count;
	ProfileUDC2Bof* bofs;
	BYTE* rsa_public_n;
	BYTE* rsa_public_e;
} ProfileUDC2;

#endif



class AgentConfig
{
public:
	ULONG agent_type;
	ULONG listener_type;
	BYTE* encrypt_key;
	ULONG sleep_delay;
	ULONG jitter_delay;
	ULONG kill_date;
	ULONG working_time;

	BYTE  exit_method;
	ULONG exit_task_id;
	ULONG download_chunk_size;

#if defined(BEACON_OPENMALLEABLEHTTP)
	ProfileHTTP profile;

#elif defined(BEACON_OPENMALLEABLESMB)
	ProfileSMB profile;

#elif defined(BEACON_OPENMALLEABLETCP)
	ProfileTCP profile;

#elif defined(BEACON_OPENMALLEABLEDNS)
	ProfileDNS profile;

#elif defined(BEACON_OPENMALLEABLEUDC2)
	ProfileUDC2 profile;

#endif

	AgentConfig();

	static void* operator new(size_t sz);
	static void operator delete(void* p) noexcept;
};
