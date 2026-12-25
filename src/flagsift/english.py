"""How English-like is some text? Used to choose between cipher keys.

The table holds one byte per letter triple: 10 * (log10(frequency) + 8.6), counted over
the prose of the manual pages on a Kali system.
"""

from __future__ import annotations

import base64
import zlib

_PACKED = (
    'c-pmm>5|*H(k0#i5eR?;v2Wb>MN*aR{_gv~)g-7Yw|!?~=GRnoyIm3`0=b+#Cz0&rgHuk63Y9^PrB6*Atd$I*rEApWH9s)>q3vZ*'
    'KZmijtRu6%+$)6Fgg-_vuh>oPM{8=_p?w%$k15q>XNRFaI?-)QJN4Ddt+YzYib=%u7^o;!)J&s*&>*dx7eo$(S|LZudv{ERVT4v!'
    'yN}ekjo_y129Kw$i?%LAF>*|LWLSqNtw@Uyt!zLQ@<=k(RLNsbidXlcHJYcH1?~`%2rgrYaQH7qJ^ZUsMc@}y3#pz3Ek`6P;jBTn'
    '_M8gD@G<Voxvt~O^}m+o*u(ZZKc>w#W*xfbS7XDDOf#nKQPt}>*iIPqd_4a1>|ev>`@Y{FqnaPjqiO4BO|5{Np^_pbiW(=~8tHXj'
    '!sS!kTD>edbipn!vM+0^1DD0<lJ`-$21^%gv~ZuH*S_M_=X5@P4Nv#1)^%8>zC4asn_7L9k8N8%mhOD`ZJM`jck{=`Rxf^auj#e?'
    'TDsRiu36XVT<msyUhQrd$1&?LNyH%bDn~3(b6t{R@Xv{O@dP{XuxgHH21etIBO%eOjcq*Z1`>sAdW)Kv7ltveLkKCBdcn*@6C*J('
    'Y4Ec`>p3?|7yDWAuAi5V569ZZPKMH#B};<jTb2wNj4CAwEW{8w9BnBh;iQ__gpHZc-V?@fuv+lQF-izooW0p`<REf1YMe`2DIX+i'
    'tQ@oqJ_hYejIE?3R0t1XcY?s%Wx*&Sl%TV}j`Q5M(}ZIlm#ukS=c5@?V@&~ZQDo;KgK)xF$x_`BB`aMSQQ(L%CA@$y<ggyNl-oPP'
    '5LP+FkhuTAckB(y*FFwdBDz;+$EoTLY)XV7=Dd8st~CN978ONRkzc;Q0a@53;@{te$@^6_z_x$DRyGs}L@c~g7CpvjE~2Jf!6Fmf'
    'li~^fRtN!qCt%%z1fBne2qqDh#mT)maG`2RkQfZK*|0@2w%fk(8l$GFgc>o?h$xDcKuO>-=M;P+`d-ZMA9w$GkqR7!>3|4WeJ)GP'
    'q`QrfWZy3qry3Jws?j48XIDDZ@=2E1Xw<?tXu%>ykW_$9*djrKz}t!-5}oJ>Lur0-xId|~Ck)Cv&EM_vdhmN4`5joLkBGj1E5Xr#'
    '6M5Y<Z$A49kPBX=6r=lNM?LR-*EfUnUDuA2>DSkoIves5Pyx{7Z~McwqWs#q@0L~tr5uW%>C+r;y*^K;ctvU!Wwd1xFph#~i=w49'
    '=B2~Ej`H$l+rk2@+#FmMRse<)MQ22>k?k<ovP`xJ5bBhJfA?uUm!;`0WtZi#pZfZ7jy+(t^vY;!Y}q3e85$`|N!K{<UsNT5yEBMh'
    'fM8g`qygYz8|25Z&#$E(o;HjNV4YjmW2|R2@B^yB{K<*|qi$K!jM`-*f-;IL$d=*`K@Mh?5Rim%mVZCmVR%k`+=XhpW@&YMteu}k'
    'WCzxIsSrD|fs37E5z3P)=1`Ai+d}9$S}{>J4dO}rq9hU`0Yc1h@H?fdr~&bH6L5}yTUQTN4_0Ay{`xhX`qAlQF__><)uHyx*2Dr7'
    'HK`c7FxRfEkR#qo&7kCPTNMDrVd^`lAO<?*i>Kw}fy%Zj7f}ggYfj06T3wql$#y`_c-^%qwqt7@Y3T}od5wPlQQ5ugpItSc`;o@6'
    'mI^+vASPhd%igJoUh|>v2x+MzN!%cyVXsh$f<kvxw*H7AiLNI?d%#Vani##dB@?(3MTsfID1mPz80-xZ=m6AwYke}hCCmlc1`_I8'
    '8IK_+0WT`B^E=bCXY`G947+8S#<@?9yRCnkxj7%Np-F12MgbKbfDvK`YEth2GwsR@`QTght~X&$CGMR*qwZ~Ns-9M8@zI^$#uJk|'
    'q&Ze+-;LT)FZb<yjh|h;S$E8j<)}YCp6xXqp@PblYA5-QWFzInvOW1emlbBE(@TNT2+^y&cWAWS0-WM%VZE3tWm`Zki3bZ6JUOD3'
    '#7nu){c8avrfT?EH|X{8Oe1&1g+Gvzg5?o-yuUNGDl0ufq66lU%J2$8xqN4RPho$O@e5W^@Y$GBYf*C2mYbGpmV{172&EQ*B_xMp'
    'T;sU_?&1UsnDDAR1QJ8r7x~WZxSR7zcECJs&$O7c-?nZqxY)HfBLGE%rbhEQ6nnH?A;Dh?R|?z*6+>{~A7B-(8i-xU=AiY{5itRd'
    'DmiOqz3!<jE!u&6ol{(P>Dw;tlj^2xbyGEgSG^w<|1shMDBh<6i$;%Q)v}@5VlS!!D(X3Haz@LMpsXRxR#fpBQe;9%RlxNyDGN%#'
    '4QN3H2Gly9U{qKSL4%+eG7dw*GqUmw^0Z)vDzK=MtPn<$x(==jA~i%hH%?IEV{HnHIDCrp9Q_JG-NRM(4}^F|;<!J5gr#qio*w&W'
    'eT=WyYh8QZnmx4U1fsDKHY&LS4ek6XOtG0)>f5VpA3x}EwDr%i*~ee6w3;M7Kab<{H7-BXux;z>Nc-dGwLZh(*J-@EWvXY<FM#fA'
    'x9)qrbPpFlY!|Ox>mR6EV*44)zRs5ngyTKd;Y{8<m>q|Hs>zz##l@<&7jTnRaJ_*2B-$hrda5DQ0d;&@`g5j^ly3Ra4QTs(;#ETN'
    '34o;ypnw9y11A91kgMNaOSB4?Km-VxR*mCGN1NjV>S;Zk&&}2^;jS({*A!Pk?_QkxW803`5Sv5!W@tW6+aAl-0`^v)%g4tHV(;{6'
    'oW|$UEU*7u`y9t$*2b|<g+1a!bA~HDy7icWJCF~T>=kS~;j{<+h~#59=gLE6wNfS}7zGxfsW1xSRJ>r%1pnBt?Vsnde1_oxPCM)8'
    '&mYI@5%%z7d#yi#Tz&Xq*{+X|wEX(#*<JqWpVK*h%-#PyO+Agn=P0l11yB)JYfC>s&H*|L9Zt8P>0|JeLash+tUn^w4=Ng84<n6r'
    '1P<m9-<zRc`glEfoZ7VaVgZs4ML?F1cr<6H>kA^Wcl{Il_GNwRb-DIqH}rKgGaILLbZp$lrkSaLN@I$~A?6YB3Uxq1TE+lXpdz*B'
    'AjT%`0wV1YQ<~Q4)kV&9BZPoTg&PQDO&SAOR<)SpfezMrP*y`jIFzWZmUXNX??H|9A)3(%134!x@M#*NbxdKyHhaX@yRt?_69;3f'
    'S6D>TLrEU$rhbkg9I^mKG)LObeOo1}u`C6t3&sIQJyp6wNfQNi16K_sYh3_XLtHY_0BtLsgPfztx@Y?AA613fukiFEI>&<qe%#FI'
    't{qiIhnr!EFJ?z2;w`{t0CdtG$PlRrxiR;kN<cL81t7SjOIcJ}cVJIPN67^s2Z`_osrm{N8(M&Pkd}ZO1Go@yo5H?J#HEZZ*T&SO'
    'U^^ot7FU>-QT<QTZq5oUW?u0DGaZodC42*(jgCbH(u5J=aFN%FGcSSr&?4Rx73zpS9LPxk8%;kdT1k;e1vRzvgWnt7kC3soA4ZwF'
    'WlS|xy51&xTK3OS70J<IWJ6uYYN=YvN(MxlLS3R~@uW4H<_U@~K`QIg2=Bmt1f`JLpkm&H5!fBCk(#=DVF{xEH_yliN<s>t<$(T#'
    'I07HWAj*pZB<tj&i_!Q6aS`3&Nr;P)H8DVe8O@vm?5_AN2`t8UHPijntG@O#4|99SF)W~GQovNT1;#z4MGcOitTw1s5@<bY&<J%c'
    'D%l5A)K+X()+RX76b$u_788X24E_<OGsH?TF^9NV$LZ+iy4{2xrfV6R>-lWDX$d@maXrnI1C#<^1syf-Z!c)bhy`{C-_{_hO4JAj'
    'l>livCTB;lRLewfU6+_mR}_|+Qr6=Hkd?h_({u2ofKqg2DNS!pMZP46zkjpuxaFt-JF6VA8j1{vJoK*hEy&j$jJF~T=3mRIl8iyT'
    'wPXT+E#QTSm?_xkFgA4y_mKF|UT==m1^D#9cOWBx8d5R>w9rA3XQV^iskNKr?x()dVAGjP(b5DlYHC@I5<yX_DWnAGF`#O{RnuFn'
    '-0B5AfE(`W)|#|rm#?Un?Y+Y}^=awM0N+|Sei>{U)<Jj0%!b0_j?2#mRaUW6;Ym1+0!ws7B?vkMyoxN>(6s0pv(kib8%mY&0PYGx'
    'lU60vZB<YTvY^3Pg^PIu)pf5ULZIDRuVkQ=A)hM1djJ4Puu?$4fekcR&<I8>A*9GMoEXirScU{BaZ(_DAWRt`4?stSZqikc<7~T>'
    'M%Jv&XIkRx^{abAu-FEWwuMwm8O2a-Q4p+wHP_{;K=BLJgNKvk>tLfa9%7kdFmN$|Fzquq@m}y?g+Uc4iI3~o=j+FLKKt|Y<JaqR'
    '`sbh5<2u%(kBoCyf;L7tFf~bBdkNS8Tar+FBH#zakEOs^5x{$yV-2)5EgFh#=9r$;B&VwZ?nANeUftNwK$`eoKkEVY|LoO-Z!U^|'
    'd-)xmS=Zb#iiykqfqIIqgvDa{6%`3Fk@-Qc3mCO!St?41#HpOM^`obvhwP8GmrM+GCmoZZSt`~+DuLZVgiPSI$_Myn5X>>|Zk4vh'
    '5>j>^#c_>K^T<&}w1EA9EL09MfYZs!1fI*#i7CAqbY42n$O71%e|qf1S=~yT@&fWl7?Ge_5YS9Xk6!j20?x<#K|xvVc_2+O46TP^'
    '^%`W=F74{8Zrr14ay5ty1X02UYzdSjqOc6N5kQv{TxaWmLvXGKfVpo&f>5*(m;H2W{iZ<n8w&)aSB}?=P73&I7QMISv3E*HMZvGA'
    's(9BR(Iv>PTgNi&<y|fuCb>muWRcSow`cIqwmPut;a2Z-H=m}ml+(seVRO1#h&pQ<JOX^ZO5Zi=vz@w+&b@ZA0FzyMJuLguG{CBt'
    'c9=eZ39rO<!?bjwUDvU0lgF*^KT=~tYv~b==-K|7{4~Ncj&|(Es|i1ZZ@O(7WVgOLSDT0Lv<qW9Tsv_#JZoR2SYO`Yca4Va+&b`%'
    'H++}o9I-N46@>s+qik&?(ybR9&<_eG{^~2iN5~tSs{6If|BrWHg|pn=0xiJa{hgThUs1Y~7C#!(S#9@YQi;xhmeIVVDK2otRD}o9'
    'wOh-K@}JA=_2coM<r&XqS&yrkKmR$8H2~-LO%K}MMnpUJpH!E7A9w4aB96WdQzJ%*ht1n|!1a8!Gtj>3PXx_g%rP*$`(j}jKLC1r'
    'tP?1s#`o70V<1L+Y|ry~ZTm;F>`<<r@%s4rST<kR*K}^rt^f7IhHW3u#qJ-Etv$^{+|mDKpp-*~`{I4)z0~v*B5ce3(ZX^>D^cDJ'
    'sGQ+oC+qL)famANz`fEgH0_eK>6uQoZxc;JpHwX09X0gMxv%ck_YXumzR-=w<h#Os{Sbd&&M79+L+bilOnmnZ-(9WuYGE61&lTvV'
    'Yd2K@nL+P%0m5HV@<%)G-nRT&(*u9Mnp+aNxq!bvaR0@;McjMezkmM45b`e7zwd$ny5<jGYOL`cg7m(`nm@1oz3uzYfA3WMfwBMf'
    '*6;iA|9T~3<2%+d`}cME1=sBFt8)O1nbHCG%^#Hj9#C$kTe}wb3aZ>meBYZf^2eHszt_%wzsUZNmr(rf&XRk1`GkYNUqLxfSw8Xj'
    '{XO^k*_{FUUMEz+y2(~tZ`A&~JuBX(F8^8%rGMJ(|HF@nDIvcDOD&QbB|vK1no1~vY9L<;6blGAZ%|Mm_)N;RA2)zCrKHgysu&sy'
    'ZCY1BEOH<PMhrcCE-$^R1yTkC30#M!*q>7ueJ{<>t!-aj$D{Ri^Q4f4cV}jRT3-U=1!a^ge8$88%1k?uF}PB&v}#DU)DVC;ch2M8'
    'OZ(=QZ!iT<B$fJ3Z~%faUS>dKhLV@PQ2u4fx0l{gmwU_}qq|Ou;?EpNZ*&E<o11*~{c84XKpjRj!F#}@z$TfSq{71I^4~G>@5F|c'
    'ZjgbLg?FUJB5xBo1uJL|o9GJL>+Ipop)3YffiOf$O>v{BLBDYV|B>{+d-z^b)Wg1j!og<@#S|BB^qJ}=^u1^&p}=BeM|?96vM)TW'
    'n`9=q#=I@y`e<MhxE~mg0RZKCl6S`vfSSl06y1A;yrXx|j_`NHejO}8iV=rMKit2XcSH0329ogsll$U#y{^8>K&2>?#kV?0nF(=B'
    '@E`c_2O@p_sN)!`xQmInxj*&TKd#5nHU6*@xaCo??3t#(wL-Nb5J$L2iw;$7)S8fOgE>5eXw$O<>sXGt-}}1X48-~Z%5~bNt_JJi'
    '*ZO#^=QclFvpycj+Mho@=6zpVH-_k&$jk;(-I>kuu5D+UC`XEwyoJp|1O%cMfjU{n+i^2PvZG)}L<)tvlIW^Y8ISOKzV>UKAw~~='
    '{HSXzUsnOlimZQwQU0D1zrC%PwH+fMW-;ZpW>`5_+-E%JbDtk;KVH6B=Ivwk>j{}Qsh3>{RTBhvo#j9|aUv|}b&3=kK+uj*^ksGu'
    '*(hiXI^GKP*j`n&oZNweH|Ms9eI2{@1NOJUr<YW8H38b?Mvd1HyGmhARVk%VjPVjnsg&kUisr6iiJ0O9T@!C+op?c{YI7~+OFOl|'
    '^T&nf{^(<@>gkx;5g=&ohxQo4^^m@6o1<6L0T&Ov<KUz7gAVyLxd6Tu5qR$1!=Je=SI|Fz$CWQNfSHyAXX|VbNf4vcf`EIfuDz4^'
    '?mr76b0Z&=E6MEwjU)%Hg)6Y=wyn$B4W~=vJZ*DY!Cl>2)d8|3>w|m>2Nueas=pvRH2Wf&#a!KSrcZyQWB-iatxukKh4U#kVE)AE'
    'W>He6#)2fYR*EP=8=sYUIayVk#+IP~wjb&=Chz-bQ)=6~YKErs5peP`Zr8L9-65Ot{Bh0h`uG_8d{k?(5&<>?S!o5CDpVU0?rc;*'
    '#{zI4Kp~yDr67+WfN~XUFfI~d%tOwQeBOvL=+pd;N^|GB1qv74x~EC3IbQ_AkMzY`aeU>uMDK!o;~T-cQKSH9K~m@RRRZ4vwU(jj'
    'nmk3Iy5QTUbZspG(LH(<I_$9O6P1;!7KLc2ayP=FwlW;jS;4BgaxIjXF7|~2%ooYL@JMmVNEHs<;>Wg~2gI`7T^+lwatjk5QSO0n'
    '!#TJhK|TZ0<l0T&e3V1B(Kr9|kcT6b3w2{pfZwEu_x6_5)pOIg6U}UJ>Z&-bqa2EwB%;f}^#k;OrTLsla=xw<tC3(JfeVbGE*#51'
    '6Vg}Da-so1@uG&mhMbN0Ok7&dbCU_G3l<Pn!~9*%^i3XU=9#(SbYm)$G<WkTScq_nq%l%ks<JSZRim*rwkoSCV*>f&Aep6PnnAt_'
    'Nw~Jn%xe>5`26wE>u{crv2S^$`?4U<+)n~fFWG2N=c@_edS!==;lqV<rtu6QX8Nsp4r-`I3Q)O!Zu9(^y2rjfA>v;j+ql<5y-(-s'
    'SeEwC?p*eBte@ATUms@_Q{lj-g1-=*oqifRj}2HC*7sZid5&Rv`VJ8II@0$1v5$Lb>zOe&QwGc~_cjLL!$oVcpppf@4#OUW#f6za'
    '>S55&7md}3NBz|meb;wSvQ+QxdIFgh)?^bPU>n;ylCboqicI0I(q`4f0b*!Sk5*7)l=JwBb|>Wl(A;5B>2lFnwra@z*^E2<1d_C&'
    'LK?e6Xv#1WK?EKEIL1c;gmlyJ?05T|e=Wl<bg={OOgx5&bnkL+W4B?a0x+c@Z*HB{Vdfhd!G_EqaZ5{n)mdF&K$FG@VRcV(@Lc0E'
    'ytaCMN;l8rx%=VxJkqKb|FQ1NkFELV(>Lcbf2`s8@mSW)OnMe|7(xv!jjhkM8E`y$$>oOWR@h?qwAeA#R;(IT(g>ORog*x$Mdmne'
    'ivl0&a#UpuFdQ(<Ga@kuf}<fmogt+b4EN2{^?eMGINjJCqw2<~se3M~NGKoWO+r9>0g1#pGjf<#-EyiS2E)SI?8Ox3bs8qmNwqf7'
    'JROz&gU;RpGB)|l)Q}N9<YJ#euM2s0L7j<D-LMs1A;|zP{;0LNFb^RtP1(-fr5n<rPKg@#=I-=Dh;dzCxf!xRBreCgp3``Q4(`2g'
    'aXEf1{S0y2gpk&5l$+6QJ9L3vL)%oI1~G%<y1V-Ud0S=;A_HhQ#EGq%r5+Mg9Af*2aY&DIN#HFaAk9be#!)0fnNOhKU7Xf=w>Jfw'
    'k&3Z(1}V_Y%z}Mj75m;b^}+ljrL*Q?8&}wtFCR<aKDyX!GPR%W@>0!sb-q(Uer(tC<Kvh=n*Md3AA8t-{(`KG<Cw-c*v^`S_N|-K'
    '!l&_UdN0aiO|gDi>6gNdt(_;fkDr4KWJj`u^yOs*!W+<w391cm8K)(AZ6Me8ef~&~^~ZMX>3aU$rlWqPUbpTU)Nt__qn;MqoR8Ti'
    '+2Lzn=hxK#Izk-4;-Kq~ZK+4z+j%_3Q14@7;&Xkat9(5_ySRYW#=?*nl&=e9Jrptp$S460@?08V^)-a);->Gesg;lqjqOy!AsV6D'
    '5CS}#Y9_z|N>frn7JHz*Ef56<9x-?T*sxF_F%+$Wl(~PE*>;tOhya$~k`SxqV=UdyCsGXK!9x1HUP;uv<u$-<x~B|`h8m`FgDm?r'
    '%GOw8L=_X}9@rC*(-2H)p!ROI5>UJ=s3nXQUKUD-01;B6E&bRg2!;{KzJJb%f39N+O|7cHy);3}siMKrzCo$BHD_?=im@t>vw1|y'
    'is*z|kE<%bGnP`#jxyL|o@{a$2n7RW(jo7bb#6r!P&K<9NcAwmi?YHuzr=4gUXu6u@O#P$(6x;{nlq<BckiMs{T<8XQON28i0%`r'
    'T2YN07v9W5vW<163B4*A6v$GtMiZ{J2S&^ha6$sxxeFf`sX|Ohg`te1$}~NnEbxPBDb5zk&a+Fd2dL-^Tb*TD&8WV(ye!(R&KP9S'
    'tu?;1^}YVP*LL@Jkm8>Z2Tz<2#eY_;(6(WDmt%tHYGON*=xg8iG`8~)hoUJV=i)lV^#|7}#iPajx^%uTHyYPyN?A}~S(9u`DCYI4'
    'gt3SY!kb{3i?Dg+Qoug?O68V3hy)M2Z2Mb&LanzFRA0y)5YTTxKJJE32_zo`G`(pvtECIZi9D^PJsmt6d?&Knyn6_lAXL8_EbL1='
    'DOJf#GTuXXNDkJ**Jb9d;QegpH*;p$Y4<FgK#o-TBhKa%LJ;FMCm_{8o<Za@s-YmY;1KL8Qr<SB_qP<B5_;cLK(vEHK=b6{E8fa4'
    '=MRYL2rflmy-Wr^hm{a<_ov=v<gF{^-5o|>{TY$p`D(jENR)+PcNerwdEzGNzgk>>^=j~Mb)P4~%HJ=M-|C-|Y$;f#$Ji74-Hn4^'
    'Da~CbaeqYTAvSoI!CpbN-*c(=h1h`ISl&gEXIH+C3IY5<5LgIceivutSb=hj5?<t4sY9{k-|M_5)aZ935S)N-<_(;$WHtV`FJ^(0'
    'vir9tG;IP!5GxU4iY-Y%V4R1%3BhZtMPsqnT1A7bHx{a^M4)?s!2nOlyH^Xum*)Dur2)F`z>e9<?-Sx8i^04Cl6{WcJ+GJj!M^(;'
    '#b5ov@8;aQDOa+8J7)Zko}u_l%m4Y~r`M|IHO}0f&kwivKq!ZPEH^!s5`%&#6Dm3)MvFS5N0R4THWR}Y-PI#Ld2`lKmZ84%R254%'
    'w2$7UlNn$c>tNb_YQt1H@pJp}`Fvf&qph#!=k|K+zdpBXy+&Ycqiq!>8z8I|r>4L>Ccq*FHQ3lkt?Y~uDE=m*VTe~SSh$&xvabr('
    'qO3p$4)v!FU>V6CkNtQYr-(&4ET8*D-SskuaU>u8e0K%E&gLuhKKUM+rd>N_w+d<lC}9%jsg^BwXb!_Lb}sG))JM!ydt(QesFi($'
    'E^e^4XJLIvXDs42jIOB+xndh1P%+k0g(j>42Ou&-Qz$iT&$WJ>p$FOhaqXvh%*XQr`mI*cx>4d-6W2Jt%JT4`FG|26ucXdL0~+Is'
    'mr5h9Z7bxvw=O?y=Dis1bZH&DpSUR+bPh}Zn9}l+z8~9Twf+2D{H!OrH)C^6?#ENR9?DrKr(>Ptpl2!69#@Y+5zECr*oeZOdy83t'
    'At^7(0sWD5T9qKpIF!sPze8z_<#yiDHUfYP@;*^AmC(#^3~r^M6NHdj6H<VF+=gWsm$ut0KMwu2n{hdYG#5#;vZPVmeSHIk^Xt4m'
    'cWj&U*!*_(wQe7ePrvsckA2#Py7!Y1<)w-$&*n)z<k4mW8Xqmi(?>IguurU=lY2Jy*|duptm7k4$jeE$yUOJ$UIlf#%?%U$m|j1g'
    '=Q5tYzV_F7>_0w!PU~_^b`&biDo+sOQL3jfM+$3J^vHpNoFr4=h2(T=@MKlW>KwE}-&}Vb#JY>GR&?Dwgoc|CkLetbCtv{Y&z~O+'
    '>R(Sj%LyMmPc*Z4?qZw(84T|3sBPL9=i2H8G3T2mXgl^^NBE8{49zms;Y6+ues4nR8&@YW(JNTH1ubV{gtee4RM#$CR~{`@Ef+6x'
    'Cre580dVK0zQ_<WEoa+&q<T{Iem#fFJjVSRMp73~<>U{+Tc9O}sxDnz!3_l`MIP!<6%;}V&<a@N8L#9Z?tZdw#4}J^W7;axJF99p'
    'IhiMw`nmsHy8V+wKz7&Z`{i-PP0#KJ(9a)B^UqT^^Su6C%;$AX?d&(PKCW?`Ydj%xY&(CT?O6j(a!gm@#Hb|iaUr#H3PUb{I)!?$'
    'V3t-Uujk!8-Ux&#$<IeXbTMtH0RoB(=D31#Bq8pE5rqM68uRbqh<#l_QGP@ML8<fXVcF|En}>96Tp?;z){B@7k8@4SkzVq6EFbMQ'
    'zRuS$_ES?0kjD>Q&>rEQ<H5l{;6;v>@(gwC+WOV;YOL)O5~J&S)4_L+P(pSk6vP`Z{B9W#)rJaU(PKP+%?oIJIqaXWZH@nYJcoIH'
    'CO}bF_mNlUJ*NtHT<SD%3zgRvz8s*|P5^t%wi1n0)wz8n{u!3>KU3HK<LY7CUX#1_=h6-?#&dp*8vukZ)c*SUpS>DCALa?0_44ab'
    '<?e6b8e&w@=FJr}Qxj(S9GvN<C~$s!;Ek{VlA9xTM<#i-dS#cOv@b7mX`$AV;Q>hip|xi$nh8rFPP-Ij$#Zl-!g#eyBE1@cTVeEi'
    'KF;G~Uyf$puIqd@KOaBNX-$2*Lkdh@)~$k?WY(rUmvor~il1c#@#doRKCB0gn8)NnYw836U#d@3)V?~Ml_5NYD0cLix9PEV+hr3d'
    'qigrm_OW-Hn$4!YerfshqP#QwwXq|#wQS@<H*KQ<vQX#of?clY<C+YwN{$aK%Sn_7YL;dc^gL*$0+(f;3WI-%J|6e-E{-}T-#vI='
    'S|zlW0Smx=p9E|TSUD&ukk`#H_<9z4ZQJ7kLU|7LU{nFTp$t&)GyN-bZ}grO&T5w!8>pLs*5V5`@6D1X$R9u&EBZe8Aj6Qh$%TZ6'
    'y$j%JO?JAV)o_rx$yd0S(bjua<RekRh&+^ID@B~sxkIkw0-{2osU5~<tkY5HrUzL|m&dj=WAuQPC6{|<gcztS=>7;naE~njpy}R?'
    '+lU}{MQ|9ZXjN#!syu(izxhlSL^q#7_uSI3Bqs<^-d%M@;G>`ET>QZ?@gHZQ=Ia&u#k?Up1AdpQ`?52p=QR*H!M1E@m9Xj4$c|~W'
    'K7xNmDh5*4-Q3NU8`2P6o?+^r&#6iN!KSTW+adIjGrHx*lHyH#GplD7h<t;V?xu88-ENR_Aob<cwDW^^>y~_1S^9rG8@&HKo3nn^'
    'wLh?5n`gg>$G!mZWJWB_(EQVd^&!mE)zd_$`MEX?i~7j0ur>SB_<oqK%TC)lr<pe(AxjK!kf(W|q(i}_`3xbSk7monzs_C1r^2RN'
    'MNrq>)~vtHnJbg?!5Xd_)L8F)jZD)4^L2#$JJ*w)C;vEVrGK0p<M%P_`$8jq?06~Ij*3qJETtcAEi?JQEurxJJ^Y&y>)S%Mpj7cv'
    'gHOSTHK;XU6ZaS90}+?U;_{g>H6R~+m30qB$2_0IST~FD=k%H;^Yb`|cCeiWO;-VrA)u;N)|Fr)o;!p0S@EsXiu(vUw<qYoDoJL8'
    'yq{;f+wSH4q!ZfY;~JbS9ARTx4^Q_6C;+(!cK$p-zt8fEuPKVJZ^}$xd=2KkFK@G|e9xW9+Zy<LwlB|MJ6ckBO-Slt`>CvWk*6U@'
    'QFxFQx5J3b52)Zs?z4xx4}rnAOFq!?s1efLz3zyOHx#HIN+L2|liFzhb$I``jv&94hAyiD^7h@`CzcV)foZTjV+0C6F>GK@tmILl'
    'N(TobOi@>;JoN@IffVA70g<q(<o9e1`_^R+<wsG3`noSDG$`BOa~GfrY02KokKYq6$h<WZ|Lgdkejjhfe-Cmg`Msa7hqb;>`oGTr'
    'OZ>+G&F`TM?qh)Msu`!jY-DiP)#c~+&fM{#U|~?RK-{neft<Syxfj)izV4dTC2iW2#zxj%+bQo#nXKfE!Bu@fEEFXHUa!FK4D~~|'
    'Z^ouZ15!8I@xAkLX;MBtBvtMZ^f?b{4^GZgOSi6v%GLtj`@ChBr7Ql*whi9?gqZ!vCc$ftF~ecwH5NE+RmyeUecH=<l=hz({T?v+'
    '3ya9t8NL)y%I{tj7>R=#04Df8-}kWp76|-!e?EOpo-x$09KG>A%|`bbeLnvSx9lIA#?Q%zfoY%$UClx_1m6I|ZknbJ9iRg82~0TB'
    'S6i<k0Ile#l8G16A}%=wvC<itAcg)LM&ID_hO2>4+DSyNoIIpsm=+v_NuG<c35uVpTO@3BT|%yz!AWpUgk8a>H<xu59<xIQh3He2'
    '_=<=7zX^F9+V>$`b~}TAGg{nJ5BMgD8C5Nog_o|$kGe9}1!OG5`$+SnPokn<SSYhN<&}76KK*_?@{PBDq#*vvKJq<CgugpCr5OjV'
    'Wd`?njl`LlqUQx9mL;48Qe|cUsG}j6D%c}HJJe%YZkz%^L=z`a6TDE82-vNLh^bl3v-@zb#sa8hMVe<d_&IY>AvXfn#1!qIu*pRP'
    'U|8sMV;1BBs2Fc5_uU^N?(LKEjxmA1T0iysG?%?cnzZ;`wh8l{_UWEt^2-QHk{s*zIMMGO<L}<ncm874{xwPT{dy$ij>Pl^7);*C'
    '3#_JNg!}vH8#JT*Od96cyq|`>SqgtgGxfP^R=oEEz=gkLT7d$T)mA8T!}bPNSS!v3#8xQKoNPi>;L(3aw*HuX#qVYslrG-ldp;39'
    '4a~KmEDyiuHl^jA#xWuy0huFc>n1UYYc#gNeFr~JKoILR)qEbu)^?zF0k(?YF=_!8id4RPK>=dL-{?%x*W??=zn@RdL)OjL?8*Bv'
    '*1R4IsRlq(+T6V>3`D6g6;_Z^K_np*Qu*m}xWr)Y9b8K)0Ch@O@jVNd$MSP0KYPx!^HhRz)zq%tspqh+un|vLp2MdX*r3g+L<Wx9'
    'f)1!8BVM%RwG<0%r03OP{2)VQDL*rzDtf>&XT(^g#=t{a!G~ezeWhm}VxCy4n~7I(7zWakmBIIOnE<p_0H(}2@L+g%d)Sha^!IEy'
    '*i3~2br{qaWCmNZ>UqyUfhThp9Qi!Yo`JjS>ZOLdNqG0r4wd_YMfo*ZNB(;LmwnAw<%VDTRhEj(M``i>%pI(41%O`iQ)O(bD#|&#'
    'SFo<8nt-G?L=H8XE2Nz0N<kFp`k@*%qAHK0lg%)$<|dDpBho_h963O_wVNFIVy4dqE=4Ql>>{L|k*rz9w-rd`UG8vh7XMZ9A<W-T'
    'Y5?^)EMoIrB$`SxQFS`M1>8UGtsR%bca5JW)pVbWZ@>o~bJbDcj~+y`ASXvdWdSm23z@?2r#%%=Iz9r(_+7tmJVA`Muw=+n2;(xt'
    'M24_?)G$x}sdc-b)tw+z@Yf7rm7n2}?4Ey8EL*cEA>Da-3qbv)Tzx)gx@W~8#3+OOiu~plMUfw*%4IX7g{S}>vv>r+;lvXrjGgW?'
    '8Kb|D?7ycuOJeZN3-6dG`8Qa(`HL;R9}zZhlfF-L>$tdDnxTYv4pYF}Fj^fefhAUDo_sg=c%l^uDAey6rCW*r*P{~mumSt8$;RKz'
    'Qsp>(k9?CRA0k`+{~T@P=)VUg|M+R&gMYcTedETvH}CHl|E5pwUMesCR21*Sfa+cw`QN53b<cCd<qNlg1vC8TV5@qMq5j`~@{?Wq'
    'w|(yk!#Bv^4;z6sr}v$5&l1Jz9#G8uJ|9H#-}8z0#rVHSFTdBx|D9G9e>vdWSp5C}H&E~YCxQ6yxzhjrC!=hB{Dr+E>mG-!eh=T~'
    'x%2n2T0w4>!&p|rLjEs2v{dr'
)
TRIGRAMS = zlib.decompress(base64.b85decode(_PACKED))
FREQUENCY = (8.2, 1.5, 2.8, 4.3, 12.7, 2.2, 2.0, 6.1, 7.0, 0.15, 0.77, 4.0, 2.4,
             6.7, 7.5, 1.9, 0.095, 6.0, 6.3, 9.1, 2.8, 0.98, 2.4, 0.15, 2.0, 0.074)


def letters(text: str) -> list[int]:
    return [ord(char) - 97 for char in text.lower() if "a" <= char <= "z"]


def score(values: list[int]) -> float:
    """Average trigram weight; English prose is about 50 and random letters about 23."""
    if len(values) < 3:
        return 0.0
    return sum(TRIGRAMS[(a * 26 + b) * 26 + c] for a, b, c in zip(values, values[1:], values[2:])) / (len(values) - 2)


def coincidence(values: list[int]) -> float:
    """Chance that two letters match: about 0.067 for English, 0.038 for random letters."""
    size = len(values)
    if size < 2:
        return 0.0
    return sum(count * (count - 1) for count in (values.count(letter) for letter in range(26))) / (size * (size - 1))
