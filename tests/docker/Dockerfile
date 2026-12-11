FROM archlinux:latest

ARG BRANCH=master

# PKGBUILD bootstraps yay-bin, which installs the AUR criterion package below.
COPY PKGBUILD /tmp/PKGBUILD

RUN pacman -Syu --noconfirm ; \
    pacman -S gcc git clang cmake pkg-config libgcrypt fakeroot sudo --noconfirm ; \
    pacman -S base-devel --noconfirm

RUN useradd -m -G wheel -s /bin/bash test ; \
    cp /tmp/PKGBUILD /home/test/ && chown test:test /home/test/PKGBUILD ; \
    sed -i 's/# %wheel ALL=(ALL) ALL/%wheel ALL=(ALL) NOPASSWD: ALL/' /etc/sudoers

USER test
RUN cd /home/test && makepkg

USER root
RUN pacman -U /home/test/*zst --noconfirm

USER test
RUN yay -S criterion --noconfirm

USER root
RUN git clone --branch "$BRANCH" https://github.com/paolostivanin/libcotp && \
    cmake -S libcotp -B libcotp/build -DCMAKE_INSTALL_PREFIX=/usr \
        -DBUILD_TESTS=ON -DCOTP_ENABLE_VALIDATION=ON && \
    cmake --build libcotp/build --parallel 2 && \
    ctest --test-dir libcotp/build --output-on-failure && \
    cmake --install libcotp/build
