// SPDX-License-Identifier: GPL-2.0-or-later
// Shared lwIP resolver and embedded root bundle for dashboard hosts.
#pragma once
#include <stdlib.h>
#include <string.h>
#include "net.h"                       // the net driver contract (host core)
#include "lwip/dns.h"
void *ktls_plat_read_bundle(size_t *len){
    extern const uint8_t _binary_cacert_pem_start[],_binary_cacert_pem_end[];
    *len=(uintptr_t)_binary_cacert_pem_end-(uintptr_t)_binary_cacert_pem_start;
    void *data=malloc(*len);
    if(data)memcpy(data,_binary_cacert_pem_start,*len);
    return data;
}
struct lookup { int used; net_resolve_cb cb; void *arg; };
static struct lookup pending[DNS_TABLE_SIZE];
static void resolved(const char *name,const ip_addr_t *ip,void *arg){
    struct lookup *r=arg;
    net_resolve_cb cb=r->cb;
    r->used=0;
    if(cb)cb(name,ip!=NULL,ip?ip4_addr_get_u32(ip_2_ip4(ip)):0,r->arg);
}
int net_resolve_async(const char *name,net_resolve_cb cb,void *arg){
    if(!name||!*name||strlen(name)>=DNS_MAX_NAME_LENGTH)return -1;
    for(unsigned i=0;i<DNS_TABLE_SIZE;i++){
        struct lookup *r=&pending[i];
        if(r->used)continue;
        *r=(struct lookup){1,cb,arg};
        ip_addr_t ip;
        err_t e=dns_gethostbyname(name,&ip,resolved,r);
        if(e==ERR_INPROGRESS)return 0;
        if(e==ERR_OK){resolved(name,&ip,r);return 0;}
        r->used=0;
        break;
    }
    return -1;
}
void net_resolve_cancel(net_resolve_cb cb,void *arg){
    // lwIP owns the slot until it calls resolved, even after cancellation.
    for(unsigned i=0;i<DNS_TABLE_SIZE;i++)
        if(pending[i].used&&pending[i].cb==cb&&pending[i].arg==arg)pending[i].cb=NULL;
}
