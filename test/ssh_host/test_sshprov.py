#!/usr/bin/env python3
"""sshprov command: loading the device host key without leaking the secret.

Compiles the firmware's own parse_sshprov() and cmd_compare() (extracted from
cmd_parser.c) against a stub key store. Checks: exact 64-digit parsing, both
halves required, the secret is wiped from the command buffer, the command is
kept out of the command history, staged secrets are zeroed after commit, and
the erase override is passed only when asked for and always cleared. Host-only;
the real key store and flash are covered by the keystore test."""
import pathlib, subprocess, sys, tempfile

root = pathlib.Path(__file__).resolve().parent.parent.parent
src = (root/'cmd_parser.c').read_text().replace('\r\n', '\n')
def cut(a, b):
    i = src.index(a); return src[i:src.index(b, i)]
cmp_ = cut('uint8_t cmd_compare(uint8_t start', '\n}\n') + '\n}\n'
i = src.index('#ifdef SSH_DEVICE_KEY\n/* sshprov'); j = src.index('#endif', i) + len('#endif')
sp = src[i:j]
assert 'ssh_keystore_random' not in sp and 'flash_sector_erase' not in sp

h = r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define SSH_DEVICE_KEY 1
#define __xdata
#define __code
#define NUL 0
#define CMD_BUF_SIZE 128
#define ERR_OK 0
#define ERR_INVALID_ARGUMENT 3
enum { KS_OK = 0, KS_EMPTY = 1, KS_FLASH = 2, KS_BAD = 3 };
uint8_t cmd_buffer[CMD_BUF_SIZE], cmd_words_len, cmd_words_b[15], err_status, cmd_nohist;
uint8_t ks_seed_in[32], ks_pub_in[32], ks_allow_erase;
static char out[4096]; static int prov_calls, prov_erase, prov_result = KS_OK;
static uint8_t seen_seed[32], seen_pub[32];
void print_string(const char*s){strncat(out,s,sizeof out-strlen(out)-1);}
void cmd_error(const char*s){err_status=ERR_INVALID_ARGUMENT;print_string("Error: ");print_string(s);}
uint8_t ssh_keystore_provision(void){prov_calls++;prov_erase=ks_allow_erase;
 memcpy(seen_seed,ks_seed_in,32);memcpy(seen_pub,ks_pub_in,32);return prov_result;}
'''
h += cmp_ + sp + r'''
static int fails;
#define CHECK(c,m) do{if(!(c)){printf("FAIL %s (line %d): out=[%s]\n",m,__LINE__,out);fails++;}}while(0)
static void run(const char*line){
 memset(cmd_buffer,0,sizeof cmd_buffer);strcpy((char*)cmd_buffer,line);out[0]=0;err_status=0;cmd_nohist=0;
 cmd_words_len=0;size_t n=strlen(line);
 for(size_t k=0;k<n;k++) if(k==0||line[k-1]==' ') cmd_words_b[cmd_words_len++]=k;
 for(size_t k=0;k<n;k++) if(cmd_buffer[k]==' ') cmd_buffer[k]=' ';
 parse_sshprov();
}
static int has_hex(const char*s){ /* any 8 consecutive hex digits left in the buffer? */
 int run=0; for(size_t k=0;k<CMD_BUF_SIZE;k++){uint8_t c=cmd_buffer[k]|0x20;
  if((c>='0'&&c<='9')||(c>='a'&&c<='f')){if(++run>=8&&k>16)return 1;}else run=0;} return 0;}
#define SEED "00112233445566778899aabbccddeeff0123456789abcdefFEDCBA9876543210"
#define PUB  "a1b2c3d4e5f60718293a4b5c6d7e8f90f0e1d2c3b4a5968778695a4b3c2d1e0f"
int main(void){
 uint8_t e1[32],e2[32];
 for(int k=0;k<32;k++){unsigned a,b;sscanf(SEED+2*k,"%2x",&a);e1[k]=a;sscanf(PUB+2*k,"%2x",&b);e2[k]=b;}
 run("sshprov seed " SEED); CHECK(!err_status&&strstr(out,"staged"),"seed staged");
 CHECK(cmd_nohist==1,"not stored in the command history"); CHECK(!memcmp(ks_seed_in,e1,32),"seed parsed (upper and lower case)");
 CHECK(!has_hex(""),"secret wiped from the command buffer");
 run("sshprov commit"); CHECK(err_status&&prov_calls==0,"commit refused with only the seed");
 run("sshprov pub " PUB); CHECK(!err_status&&!memcmp(ks_pub_in,e2,32),"pub staged");
 run("sshprov commit"); CHECK(!err_status&&prov_calls==1&&prov_erase==0,"commit without erase override");
 CHECK(strstr(out,"Reboot"),"tells to reboot"); CHECK(!memcmp(seen_seed,e1,32)&&!memcmp(seen_pub,e2,32),"store received both values");
 CHECK(ks_allow_erase==0,"erase override cleared"); 
 { uint8_t z[32]={0}; CHECK(!memcmp(ks_seed_in,z,32)&&!memcmp(ks_pub_in,z,32),"staged secrets zeroed after commit"); }
 run("sshprov commit"); CHECK(err_status&&prov_calls==1,"second commit refused: staging cleared");
 run("sshprov seed " SEED); run("sshprov pub " PUB); run("sshprov commit erase");
 CHECK(!err_status&&prov_calls==2&&prov_erase==1&&ks_allow_erase==0,"erase override passed once, then cleared");
 prov_result=KS_FLASH; run("sshprov seed " SEED); run("sshprov pub " PUB); run("sshprov commit");
 CHECK(err_status&&strstr(out,"refused"),"store refusal reported"); prov_result=KS_OK;
 { uint8_t z[32]={0}; CHECK(!memcmp(ks_seed_in,z,32),"secrets zeroed even when the store refuses"); }
 run("sshprov seed " SEED "0"); CHECK(err_status,"65 digits refused");
 { uint8_t z[32]={0}; CHECK(!memcmp(ks_seed_in,z,32),"partial value cleared"); }
 run("sshprov seed 00112233445566778899aabbccddeeff0123456789abcdefFEDCBA987654321"); CHECK(err_status,"63 digits refused");
 run("sshprov seed 00112233445566778899aabbccddeeff0123456789abcdefFEDCBA98765432zz"); CHECK(err_status,"non-hex refused");
 run("sshprov seed"); CHECK(err_status,"missing value refused"); run("sshprov"); CHECK(err_status,"usage on bare command");
 if(fails) return 1; printf("PASS sshprov: staging, wipe, no history, erase override\n"); return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
    c = pathlib.Path(d)/'t.c'; c.write_text(h); exe = pathlib.Path(d)/'t'
    r = subprocess.run(['gcc','-O1','-g','-w','-fsanitize=address,undefined','-fno-pie','-no-pie','-o',str(exe),str(c)],
                       capture_output=True, text=True)
    if r.returncode: print(r.stderr); sys.exit(1)
    r = subprocess.run([str(exe)], capture_output=True, text=True)
    print(r.stdout, r.stderr); sys.exit(r.returncode)
