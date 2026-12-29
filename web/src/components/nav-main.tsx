"use client";

import { ChevronDown } from "lucide-react";
import * as React from "react";
import { AppLink } from "@/components/app-link";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { isNavActive, NAV_ITEMS } from "@/lib/nav";

export function NavMain({ pathname, onNavigate }: { pathname: string; onNavigate?: () => void }) {
  const { state, isMobile } = useSidebar();
  const [open, setOpen] = React.useState(true);
  // When collapsed to icons, keep the group open so the icon rail stays navigable.
  const iconCollapsed = state === "collapsed" && !isMobile;

  return (
    <Collapsible open={iconCollapsed ? true : open} onOpenChange={setOpen} className="group/collapsible">
      <SidebarGroup>
        <SidebarGroupLabel asChild>
          <CollapsibleTrigger className="w-full justify-between gap-2 hover:bg-sidebar-accent hover:text-sidebar-foreground">
            <span>工作台</span>
            <ChevronDown className="transition-transform duration-200 group-data-[state=open]/collapsible:rotate-180" />
          </CollapsibleTrigger>
        </SidebarGroupLabel>
        <CollapsibleContent>
          <SidebarGroupContent>
            <SidebarMenu>
              {NAV_ITEMS.map((item) => (
                <SidebarMenuItem key={item.href}>
                  <SidebarMenuButton asChild isActive={isNavActive(pathname, item.href)} tooltip={item.title}>
                    <AppLink href={item.href} onClick={onNavigate}>
                      <item.icon />
                      <span>{item.title}</span>
                    </AppLink>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </CollapsibleContent>
      </SidebarGroup>
    </Collapsible>
  );
}
