#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../../ssh/ssh_authorized_key.h"

static int load(const char *s){ssh_key_src=(const unsigned char *)s;return ssh_authorized_key_load();}
static int match(const unsigned char *k){memcpy(ssh_auth_key,k,32);return ssh_authorized_key_match();}

int main(void)
{
 /* Public RFC8032 vector key encoded as a standard OpenSSH blob. */
 char line[256];unsigned char key[32],zero[32]={0};unsigned checks=0;
 assert(fgets(line,sizeof line,stdin));
 for(unsigned i=0;i<32;i++){unsigned n;assert(scanf("%2x",&n)==1);key[i]=n;}
 ssh_authorized_key_clear();assert(!ssh_authorized_key_enabled());checks++;
 /* With no enrolled key nothing matches, including the all-zero key. */
 assert(!match(key));assert(!match(zero));assert(!ssh_authorized_key_export());checks+=3;
 assert(load(line));checks++;
 assert(ssh_authorized_key_enabled());assert(match(key));checks+=2;
 assert(!match(zero));checks++;
 for(unsigned i=0;i<32;i++){key[i]^=0x80;assert(!match(key));key[i]^=0x80;checks++;}
 assert(ssh_authorized_key_export()==80);checks++;
 assert(!memcmp(ssh_key_line,line,80)&&!ssh_key_line[80]);checks++;
 /* A trailing printable comment is accepted and not exported. */
 {char c[256];strcpy(c,line);c[80-1+1]=0;char *nl=strchr(c,'\n');if(nl)*nl=0;strcat(c," owner@pc");
  assert(load(c));assert(match(key));assert(ssh_authorized_key_export()==80);checks+=3;}
 /* Failed changes retain the enrolled key. */
 for(unsigned i=0;i<80;i++) {
  char bad[256];strcpy(bad,line);bad[i]='!';
  assert(!load(bad));checks++;
  assert(match(key));checks++;
 }
 char bad[256];strcpy(bad,line);strcat(bad,"ssh-ed25519 invalid\n");
 assert(!load(bad));checks++;
 assert(!load("ssh-rsa AAAA\n"));assert(!load(""));assert(match(key));checks+=3;
 ssh_authorized_key_clear();assert(!match(key));checks++;
 assert(!ssh_authorized_key_export());checks++;
 puts("PASS authorized key import/export, malformed replacement retention and revocation");
 printf("checks=%u\n",checks);
}
