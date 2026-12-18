#!/usr/bin/env python3
"""flashscan command: read-only flash survey.

Compiles the firmware's own parse_flashscan() (extracted from cmd_parser.c) with
the real atoi_hex()/atoi_short() against a simulated flash. The harness defines
NO erase/program function, so the build fails to link if the command ever calls
one: read-only is enforced structurally, not just asserted. Host-only."""
import pathlib, subprocess, sys, tempfile

root = pathlib.Path(__file__).resolve().parent.parent.parent
src = (root/'cmd_parser.c').read_text().replace('\r\n', '\n')

def cut(a, b):
    i = src.index(a); return src[i:src.index(b, i)]

atoi = cut('uint8_t atoi_hex(uint8_t idx)', '// Returns 0 or the number of digits') \
     + cut('uint8_t atoi_short(uint8_t idx)', '\n}\n') + '\n}\n'
i = src.index('#ifdef FLASHSCAN\n/* flashscan'); j = src.index('#endif', i) + len('#endif')
fs = src[i:j]
for banned in ('flash_write_bytes', 'flash_sector_erase', 'flash_default_config'):
    assert banned not in fs, banned

h = r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define __xdata
#define __code
#define FLASHSCAN 1
#define NUL 0
#define CMD_BUF_SIZE 128
#define FLASH_BUF_SIZE 512
#define FLASH_SECTOR_SIZE 0x1000
#define ERR_OK 0
#define ERR_INVALID_ARGUMENT 3
uint8_t cmd_buffer[CMD_BUF_SIZE], cmd_words_len, cmd_words_b[15], err_status;
uint8_t hexvalue[4], atoi_results_u8, flash_buf[FLASH_BUF_SIZE], cmd_nohist;
uint16_t atoi_results_short; uint32_t flash_size;
struct { uint32_t addr; uint16_t len; } flash_region;
static uint8_t flash[1<<21]; static char out[8192]; static long reads;
void print_string(const char*s){strncat(out,s,sizeof out-strlen(out)-1);}
void write_char(char c){char t[2]={c,0};strncat(out,t,sizeof out-strlen(out)-1);}
void print_long(uint32_t a){char t[16];sprintf(t,"0x%08x",(unsigned)a);print_string(t);}
void print_short(uint16_t a){char t[16];sprintf(t,"0x%04x",a);print_string(t);}
void cmd_error(const char*s){err_status=ERR_INVALID_ARGUMENT;print_string("Error: ");print_string(s);}
void flash_read_bulk(uint8_t*d){reads++;memcpy(d,flash+flash_region.addr,flash_region.len);}
'''
h += atoi + fs + r'''
static int fails;
#define CHECK(c,m) do{if(!(c)){printf("FAIL %s (line %d): out=[%s]\n",m,__LINE__,out);fails++;}}while(0)
/* tokenise "flashscan A B" by hand: words separated by one space */
static void run(const char*line){
 strcpy((char*)cmd_buffer,line);out[0]=0;err_status=ERR_OK;cmd_nohist=0;reads=0;
 cmd_words_len=0;size_t n=strlen(line);
 for(size_t k=0;k<n;k++) if(k==0||line[k-1]==' ') cmd_words_b[cmd_words_len++]=k;
 for(size_t k=0;k<n;k++) if(cmd_buffer[k]==' ') cmd_buffer[k]=' ';
 parse_flashscan();
}
int main(void){
 flash_size=1<<21; memset(flash,0xff,sizeof flash);
 flash[0x1f9000+0x10]=0x42; flash[0x1f9000+0x7ff]=0x01;       /* one DATA sector */
 flash[0x1fc000]=0x1c;                                          /* another */
 run("flashscan 1f0000");
 CHECK(strstr(out,"0x001f0000-0x001f0fff BLANK")&&!strstr(out,"DATA"),"single blank sector");
 CHECK(cmd_nohist==1,"never stored in the command history"); CHECK(reads==8,"8 reads of 512 B per sector");
 run("flashscan 1f0000 16");
 CHECK(strstr(out,"0x001f0000-0x001f8fff BLANK"),"blank run before data");
 CHECK(strstr(out,"0x001f9000 DATA n=0x0002 first=0x0010 sum=0x0043"),"data sector stats");
 CHECK(strstr(out,"0x001fa000-0x001fbfff BLANK"),"blank run after data");
 CHECK(strstr(out,"0x001fc000 DATA n=0x0001 first=0x0000 sum=0x001c"),"second data sector");
 run("flashscan 1ff000"); CHECK(strstr(out,"0x001ff000-0x001fffff BLANK"),"last sector blank");
 run("flashscan 1ff000 2"); CHECK(err_status&&reads==0,"past end of flash refused, nothing read");
 run("flashscan 1f0800"); CHECK(err_status&&reads==0,"unaligned refused");
 run("flashscan 1f000"); CHECK(err_status&&reads==0,"five digits refused");
 run("flashscan 01f0000"); CHECK(err_status&&reads==0,"seven digits refused");
 run("flashscan 1g0000"); CHECK(err_status&&reads==0,"non-hex refused");
 run("flashscan"); CHECK(err_status&&reads==0,"missing address refused");
 run("flashscan 100000 65"); CHECK(err_status&&reads==0,"more than 64 sectors refused");
 run("flashscan 100000 0"); CHECK(err_status&&reads==0,"zero sectors refused");
 flash_size=0; run("flashscan 000000"); CHECK(err_status&&reads==0,"unknown flash size refused");
 flash_size=1<<21; run("flashscan 000000 64"); CHECK(!err_status&&reads==512,"64 sectors accepted");
 { uint8_t before[1<<21]; memcpy(before,flash,sizeof flash); run("flashscan 000000 64");
   CHECK(!memcmp(before,flash,sizeof flash),"flash unchanged"); }
 if(fails) return 1; printf("PASS flashscan: read-only survey, stats and refusals\n"); return 0;
}
'''
with tempfile.TemporaryDirectory() as d:
    c = pathlib.Path(d)/'t.c'; c.write_text(h)
    exe = pathlib.Path(d)/'t'
    r = subprocess.run(['gcc','-O1','-g','-w','-fsanitize=address,undefined','-fno-pie','-no-pie','-o',str(exe),str(c)],
                       capture_output=True, text=True)
    if r.returncode: print(r.stderr); sys.exit(1)
    r = subprocess.run([str(exe)], capture_output=True, text=True)
    print(r.stdout, r.stderr); sys.exit(r.returncode)
