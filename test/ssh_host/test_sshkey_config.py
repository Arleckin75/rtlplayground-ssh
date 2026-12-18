#!/usr/bin/env python3
"""sshkey persistence through the real config path.

Compiles the firmware's own cmd_compare(), cmd_tokenize(), the `sshkey` command
branch and execute_config() (extracted from cmd_parser.c) together with the real
ssh_authorized_key.c. Flash is a byte image; the "device" is replayed from it
the way boot does. Host-only: it does not exercise the web upload, the flash
driver or the 8051 build."""
import pathlib, subprocess, sys, tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

root = pathlib.Path(__file__).resolve().parent.parent.parent
src = (root/'cmd_parser.c').read_text().replace('\r\n', '\n')

def cut(a, b):
    i = src.index(a); return src[i:src.index(b, i)]

cmp_ = cut('uint8_t cmd_compare(uint8_t start', '\n}\n') + '\n}\n'
tok = cut('void cmd_tokenize(void) __banked', '// Print GPIO status')
i = src.index('else if (cmd_compare(0,"sshkey")) {'); j = src.index('#endif', i)
branch = src[i:j]
cfg = cut('void execute_config(void) __banked', '// Execute multiple commands')

def pub(seed):
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32).public_key().public_bytes(
        Encoding.OpenSSH, PublicFormat.OpenSSH).decode()

K1, K2 = pub(1), pub(2)
raw = lambda seed: Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32).public_key().public_bytes(
    Encoding.Raw, PublicFormat.Raw).hex()

harness = r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define SSH 1
#define NUL 0
#define CMD_BUF_SIZE 128
#define N_WORDS 15
#define ERR_OK 0
#define ERR_TOO_MANY_ARGUMENTS 1
#define ERR_CMD_TOO_LONG 2
#define ERR_INVALID_ARGUMENT 3
#define CONFIG_START 0
#define CONFIG_LEN 1024
#define FLASH_READ_BURST_SIZE 0x100
#define PASSWORD "1234"
#include "ssh/ssh_authorized_key.h"
uint8_t cmd_buffer[CMD_BUF_SIZE], cmd_words_len, cmd_words_b[N_WORDS], err_status;
char save_cmd, passwd[21]; uint8_t flash_buf[256]; uint8_t image[CONFIG_LEN];
struct { uint32_t addr; uint16_t len; } flash_region;
static char out[4096];
void print_string(const char*s){strncat(out,s,sizeof out-strlen(out)-1);}
void print_string_x(uint8_t*s){strncat(out,(char*)s,sizeof out-strlen(out)-1);}
void write_char(char c){char t[2]={c,0};strncat(out,t,sizeof out-strlen(out)-1);}
void cmd_error(const char*s){err_status=ERR_INVALID_ARGUMENT;print_string(s);}
void strtox(char*d,const char*s){strcpy(d,s);}
void flash_read_bulk(uint8_t*d){memcpy(d,image+flash_region.addr,256);}
void clear_command_history(void){}
void cmd_parser(void);
'''
harness += cmp_ + tok + 'void cmd_parser(void){\n err_status=ERR_OK;\n if(0){}\n ' + branch + '\n}\n' + cfg
harness += r'''
static int fails;
#define CHECK(c,m) do{if(!(c)){printf("FAIL %s (line %d)\n",m,__LINE__);fails++;}}while(0)
static void boot(const char*cfgtext){memset(image,0,sizeof image);strncpy((char*)image,cfgtext,sizeof image-1);out[0]=0;execute_config();}
static void run(const char*line){strcpy((char*)cmd_buffer,line);out[0]=0;cmd_tokenize();if(err_status==ERR_OK)cmd_parser();}
int main(int argc,char**argv){
 const char*k1=argv[1],*k2=argv[2];char t[1024];
 /* a fresh boot with no key enrolled */
 boot("");CHECK(!ssh_key_enrolled,"no key after empty config");
 /* the config line enrols the key; the key survives a second boot from the same image */
 snprintf(t,sizeof t,"sshkey %s\n",k1);boot(t);CHECK(ssh_key_enrolled,"key enrolled from config");
 run("sshkey show");CHECK(!strncmp(out,k1,strlen(k1)),"show returns the key from config");
 boot(t);CHECK(ssh_key_enrolled,"key enrolled again after second boot");
 /* CRLF line ends and other commands around it */
 snprintf(t,sizeof t,"# c\r\nsshkey %s\r\n",k1);boot(t);CHECK(ssh_key_enrolled,"CRLF config enrols");
 /* the tokenizer allows 14 words, so 11 comment words; 12 are refused */
 snprintf(t,sizeof t,"sshkey %s a b c d e f g h i j k\n",k1);boot(t);CHECK(ssh_key_enrolled,"key with an 11-word comment (14 words is the tokenizer limit)");
 snprintf(t,sizeof t,"sshkey %s a b c d e f g h i j k l\n",k1);boot(t);
 CHECK(!ssh_key_enrolled,"too many words are refused rather than half-applied");
 /* a later line replaces the earlier one, as in a replayed history */
 snprintf(t,sizeof t,"sshkey %s\nsshkey %s\n",k1,k2);boot(t);run("sshkey show");CHECK(!strncmp(out,k2,strlen(k2)),"last config line wins");
 /* off at the end of the config leaves no key */
 snprintf(t,sizeof t,"sshkey %s\nsshkey off\n",k1);boot(t);CHECK(!ssh_key_enrolled,"off in config disables");
 /* a damaged line leaves the previous key from the same config intact */
 snprintf(t,sizeof t,"sshkey %s\nsshkey ssh-ed25519 AAAAbad\n",k1);boot(t);run("sshkey show");CHECK(ssh_key_enrolled&&!strncmp(out,k1,strlen(k1)),"damaged later line keeps the earlier key");
 /* an overlong line is skipped as the config reader does, not applied */
 {char big[400];int n=snprintf(big,sizeof big,"sshkey %s ",k1);memset(big+n,'x',140);big[n+140]=0;snprintf(t,sizeof t,"%s\nsshkey off\n",big);boot(t);CHECK(!ssh_key_enrolled,"overlong line skipped");}
 /* the config reader keeps lines of at most 126 characters; the SSH shell accepts 127,
  * so a 127-character enrolment works interactively but is skipped on replay */
 {char l[200];int n=snprintf(l,sizeof l,"sshkey %s ",k1);memset(l+n,'y',126-n);l[126]=0;snprintf(t,sizeof t,"%s\n",l);boot(t);CHECK(ssh_key_enrolled,"126-char line accepted");
  memset(l+n,'y',127-n);l[127]=0;snprintf(t,sizeof t,"%s\n",l);boot(t);CHECK(!ssh_key_enrolled,"127-char line is skipped on replay");}
 /* the key is dropped when the config no longer has it, even after an earlier boot */
 snprintf(t,sizeof t,"sshkey %s\n",k1);boot(t);boot("");CHECK(!ssh_key_enrolled,"config without the line clears the old key");
 if(!fails)puts("PASS sshkey config replay: 13 cases");
 return fails?1:0;
}
'''
with tempfile.TemporaryDirectory() as td:
    c = pathlib.Path(td)/'sshkey_config.c'; c.write_text(harness)
    exe = pathlib.Path(td)/'t'
    subprocess.run(['gcc','-std=gnu11','-g','-O1','-w','-fsanitize=address,undefined',
        '-fno-sanitize-recover=undefined','-fno-omit-frame-pointer','-include',str(root/'test/ssh_host/compat.h'),
        '-I',str(root),str(c),str(root/'ssh/ssh_authorized_key.c'),'-o',str(exe)],check=True,cwd=root)
    sys.exit(subprocess.run([str(exe),K1,K2],cwd=root).returncode)
