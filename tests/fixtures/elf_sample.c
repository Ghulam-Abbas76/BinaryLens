int add_numbers(int a,int b){return a+b;}
int loop_sum(const int*p,int n){int s=0,i;for(i=0;i<n;i++)s+=p[i]*3;return s;}
int twice(int x){return add_numbers(x,x)+loop_sum(&x,1);}
