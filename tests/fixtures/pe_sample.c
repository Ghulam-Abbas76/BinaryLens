#include <stdio.h>
#include <string.h>
__attribute__((noinline)) int add_numbers(int a,int b){return a+b;}
__attribute__((noinline)) int loop_sum(const int*p,int n){int s=0,i;for(i=0;i<n;i++)s+=p[i]*3;return s;}
__attribute__((noinline)) int pick(int k){switch(k){case 0:return 11;case 1:return 29;case 2:return 37;case 3:return 41;case 4:return 59;case 5:return 61;case 6:return 73;default:return -1;}}
__attribute__((noinline)) void copy_in(const char*s){char buf[32];strcpy(buf,s);puts(buf);}
int main(int c,char**v){int a[4]={1,2,3,4};printf("AUDIT_MARKER %d %d %d\n",add_numbers(c,2),loop_sum(a,4),pick(c));if(c>1)copy_in(v[1]);return 0;}
