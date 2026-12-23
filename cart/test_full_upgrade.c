/* Exercise the real shelf bank switch using two signed successive releases.
 * No device or file writes. Pass two SDK stage_embedded.py slot-zero banks. */
#include <assert.h>
#include "shelf.c"
static unsigned char banks[2][BANK_MAX],next[BANK_MAX];
static int lengths[2],writes;
static int side(const char *path){return path[4]=='0'?path[5]-'A':-1;}
int bank_open(int write){return 1;}
void bank_close(void){}
int cart_bank_size(const char *path){int s=side(path);return s<0||!lengths[s]?-1:lengths[s];}
int bank_read(const char *path,void *dst,unsigned max){
    int n=cart_bank_size(path);
    if(n<0||n>max)return -1;
    memcpy(dst,banks[side(path)],n);return n;
}
int bank_write(const char *path,const void *src,unsigned n){
    assert(side(path)==1&&lengths[1]==0&&n<=BANK_MAX);
    memcpy(banks[1],src,n);lengths[1]=n;writes++;return 1;
}
static int load(const char *path,void *dst){
    FILE *f=fopen(path,"rb");assert(f);
    int n=fread(dst,1,BANK_MAX,f);fclose(f);assert(n>48);return n;
}
int main(int argc,char **argv){
    assert(argc==3);
    lengths[0]=load(argv[1],banks[0]);
    int n=load(argv[2],next)-48;
    unsigned char *code=next+48;
    shelf_init();assert(shelf_count()==1);
    unsigned version=shelf_get(0)->version;
    assert(!strcmp(shelf_full_install(code,n,1,0),"ALREADY_PRESENT"));
    assert(!strcmp(shelf_full_install(banks[0]+48,lengths[0]-48,1,1),"VERSION_CONFLICT"));
    code[n-1]^=1;
    assert(!strcmp(shelf_full_install(code,n,1,1),"BAD_SIGNATURE_OR_LAYOUT"));
    code[n-1]^=1;
    lengths[1]=12;
    assert(!strcmp(shelf_full_install(code,n,1,1),"BANK_OCCUPIED"));
    lengths[1]=0;
    assert(!strcmp(shelf_full_install(code,n,0,1),"READY")&&!writes);
    assert(!strcmp(shelf_full_install(code,n,1,1),"INSTALLED")&&writes==1);
    shelf_init();
    assert(shelf_count()==1&&shelf_get(0)->version>version);
    printf("Upgrade %u -> %u verified\n",version,shelf_get(0)->version);
    banks[1][0]^=1;shelf_init();
    assert(shelf_count()==1&&shelf_get(0)->version==version);
    puts("Rollback verified");
}
unsigned cart_clock_us(void){abort();}
unsigned cart_keys(void){abort();}
void cart_display(const unsigned *pixels){abort();}
int CART_CALL graphics_finish(void){abort();}
int CART_CALL graphics_begin(uint32_t n){abort();}
int CART_CALL graphics_texture(unsigned a,unsigned b,unsigned c,const uint32_t *p){abort();}
int CART_CALL graphics_draw(const struct cart_vertex *p,unsigned n,unsigned m,unsigned f){abort();}
